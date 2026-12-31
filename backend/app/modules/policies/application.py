"""Rules, objects and templates: synchronisation, history and queries."""

import gzip
import hashlib
import uuid
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import Select, all_, and_, any_, delete, func, literal, not_, or_, select
from sqlalchemy.dialects.postgresql import MultiRange, Range, distinct_on, insert
from sqlalchemy.orm import Session, undefer

from app.core.concurrency import check_version
from app.core.config import get_settings
from app.core.db import utcnow
from app.core.errors import NotFound, Unprocessable
from app.core.pagination import PageParams, paginate
from app.modules.firewalls.infrastructure import Firewall, FirewallScope, Scope, open_connector
from app.modules.identity import application as identity
from app.modules.identity.domain import Principal
from app.modules.integrations import application as integrations
from app.modules.policies.domain import Range as Numbers
from app.modules.policies.domain import Resolver, address_range, gained_hits, merge, port_ranges, total_hits
from app.modules.policies.infrastructure import (
    PolicyObject,
    PolicyRule,
    PolicySnapshot,
    PolicyTemplate,
    RuleEvent,
    RuleUsageDay,
)
from connectors.contracts import (
    AuthenticationFailed,
    ConnectorError,
    FirewallConnector,
    NormalizedRule,
    NormalizedScope,
    NormalizedTemplate,
    Policy,
    RuleHits,
)

log = structlog.get_logger(__name__)
_PARALLEL_READINGS = 5  # gentle on Panorama, which relays every one of them
_ORDER = {"pre": 0, "local": 1, "post": 2}

# Fields of a rule whose change is worth a line in its history. A new position alone is not: adding one rule at
# the top would otherwise mark every rule below it.
TRACKED = (
    "name", "rule_type", "source_zones", "sources", "destination_zones", "destinations", "applications", "services",
    "action", "security_profile", "enabled", "description", "tags", "negate_source", "negate_destination", "targets",
    "target_negate", "translated_sources", "translated_destinations", "translated_port",
)  # fmt: skip
Reading = dict[tuple[str, str], list[RuleHits] | None]  # (serial number, virtual system)


# -- synchronisation


def sync(db: Session, integration_id: uuid.UUID) -> dict[str, Any]:
    """Runs after the firewalls and device groups are stored. Reads everything first, then writes once."""
    row = integrations.get(db, integration_id)
    first = db.scalar(select(func.count()).where(PolicySnapshot.integration_id == integration_id)) == 0
    where = Where.load(db, integration_id)
    scopes = [
        NormalizedScope(s.external_id, s.name, s.kind, where.parent(s))  # type: ignore[arg-type]
        for s in where.scopes.values()
    ]
    members = sorted({(f.external_id or "", vsys) for f, _, vsys in where.members if f.connected})
    origin = row.data_origin
    connector = open_connector(get_settings(), row)
    db.commit()  # do not hold a transaction open while waiting for the network
    try:
        policy = connector.policy(scopes)
        readings = _read_hits(connector, members)
    finally:
        connector.close()
    result = _store_rules(db, where, integration_id, origin, policy, scopes, first=first)
    result["objects"] = _store_objects(db, where, integration_id, origin, policy)
    result["templates"] = _store_templates(db, integration_id, origin, policy)
    _store_hits(db, where, integration_id, readings)
    _store_snapshot(db, integration_id, policy)
    db.commit()
    return result | {"hit_counts_failed": sum(r is None for r in readings.values())}


def _read_hits(connector: FirewallConnector, members: list[tuple[str, str]]) -> Reading:
    def read(member: tuple[str, str]) -> list[RuleHits] | None:
        try:
            return connector.rule_hits(*member)
        except AuthenticationFailed:
            raise
        except ConnectorError as exc:
            # The rules themselves are known, so one silent firewall must not stop the rest.
            log.warning("hit_count_failed", firewall=member[0], vsys=member[1], reason=str(exc))
            return None

    with ThreadPoolExecutor(_PARALLEL_READINGS) as pool:
        return dict(zip(members, pool.map(read, members), strict=True))


@dataclass
class Where:
    """Which rules reach which firewalls: a scope reaches its own firewalls and those of every scope below it."""

    scopes: dict[uuid.UUID, Scope]
    members: list[tuple[Firewall, uuid.UUID, str]]
    below: dict[uuid.UUID, list[Firewall]] = field(default_factory=dict)

    @classmethod
    def load(cls, db: Session, integration_id: uuid.UUID | None = None) -> "Where":
        scopes = select(Scope).where(Scope.removed_at.is_(None))
        members = (
            select(Firewall, FirewallScope.scope_id, FirewallScope.vsys)
            .join(FirewallScope, FirewallScope.firewall_id == Firewall.id)
            .where(Firewall.removed_at.is_(None))
        )
        if integration_id:
            scopes = scopes.where(Scope.integration_id == integration_id)
            members = members.where(Firewall.integration_id == integration_id)
        self = cls(
            {s.id: s for s in db.scalars(scopes)}, [(r[0], r[1], r[2]) for r in db.execute(members).unique().all()]
        )
        found: dict[uuid.UUID, dict[uuid.UUID, Firewall]] = defaultdict(dict)
        for firewall, scope_id, _ in self.members:
            for place in self.chain(scope_id):
                found[place][firewall.id] = firewall
        self.below = {k: sorted(v.values(), key=lambda f: f.hostname) for k, v in found.items()}
        return self

    def chain(self, scope_id: uuid.UUID) -> list[uuid.UUID]:
        """The scope and everything above it."""
        result: list[uuid.UUID] = []
        place: uuid.UUID | None = scope_id
        while place in self.scopes and place not in result:
            result.append(place)  # type: ignore[arg-type]
            place = self.scopes[place].parent_id  # type: ignore[index]
        return result

    def parent(self, scope: Scope) -> str | None:
        above = self.scopes.get(scope.parent_id) if scope.parent_id else None
        return above.external_id if above else None

    def firewalls(self, rule: PolicyRule) -> list[Firewall]:
        return self.reached(rule.scope_id, rule.targets, rule.target_negate)

    def reached(self, scope_id: uuid.UUID, targets: Sequence[str], negate: bool) -> list[Firewall]:
        named = set(targets)
        return [f for f in self.below.get(scope_id, []) if not named or (f.external_id in named) != negate]


def _range_values(ranges: list[Numbers]) -> list[Range[Any]]:
    return [Range(a, b, bounds=("(" if a is None else "[") + ")") for a, b in ranges]  # type: ignore[arg-type]


def _sort_key(integration_id: uuid.UUID, scope: Scope, depth: int, rule: NormalizedRule) -> str:
    """Evaluation order: pre-rules from the top scope down, local rules, then post-rules from the bottom up."""
    level = 99 - depth if rule.rulebase == "post" else depth
    kind = 0 if rule.kind == "security" else 1
    return f"{integration_id.hex[:12]}{kind}{_ORDER[rule.rulebase]}{level:02}{scope.name}\x1f{rule.position:06}"


def _store_rules(
    db: Session, where: Where, integration_id: uuid.UUID, origin: str, policy: Policy,
    scopes: Sequence[NormalizedScope], *, first: bool,
) -> dict[str, Any]:  # fmt: skip
    now = utcnow()
    by_external = {s.external_id: s for s in where.scopes.values()}
    resolver = Resolver(policy.objects, {s.external_id: s.parent_external_id for s in scopes})
    known: dict[tuple[Any, ...], PolicyRule] = {
        (r.scope_id, r.kind, r.rulebase, r.external_id): r
        for r in db.scalars(select(PolicyRule).where(PolicyRule.integration_id == integration_id))
    }
    count: Counter[str] = Counter()
    seen: set[uuid.UUID] = set()
    for item in policy.rules:
        scope = by_external[item.scope_external_id]
        place = (scope.id, item.kind, item.rulebase)
        named = f"name:{item.name}"
        rule = known.get((*place, item.uuid or named))
        if rule is None and item.uuid:
            rule = known.get((*place, named))  # known from before the system gave rules a UUID
        if rule is not None and rule.id in seen:
            log.warning("duplicate_rule", rule=item.name, scope=scope.name)
            continue
        values = {f: _plain(getattr(item, f)) for f in TRACKED}
        event: RuleEvent | None = None
        if rule is None:
            rule = PolicyRule(
                id=uuid.uuid4(), integration_id=integration_id, scope_id=scope.id, kind=item.kind,
                rulebase=item.rulebase, data_origin=origin, hits={}, revision=1,
            )  # fmt: skip
            db.add(rule)
            count["added"] += 1
            if not first:  # the first synchronisation finds everything; that is not news
                event = RuleEvent(kind="added")
        else:
            changes = {f: {"before": getattr(rule, f), "after": v} for f, v in values.items() if getattr(rule, f) != v}
            if rule.removed_at:
                event = RuleEvent(kind="returned", changes=changes)
                count["added"] += 1
            elif changes:
                event = RuleEvent(kind="changed", changes=changes)
                count["changed"] += 1
        seen.add(rule.id)
        for name, value in values.items():
            setattr(rule, name, value)
        _resolve(rule, item, resolver)
        rule.external_id, rule.uuid = item.uuid or named, item.uuid
        rule.position = item.position
        rule.sort_key = _sort_key(integration_id, scope, len(where.chain(scope.id)) - 1, item)
        rule.provider_attributes = item.provider_attributes
        rule.last_seen_at, rule.removed_at = now, None
        if event:
            _record(db, rule.id, event)
    for rule in known.values():
        if rule.id not in seen and rule.removed_at is None:
            rule.removed_at = now
            _record(db, rule.id, RuleEvent(kind="removed"))
            count["removed"] += 1
    db.flush()
    kinds = Counter(r.kind for r in policy.rules)
    return {
        "security_rules": kinds["security"], "nat_rules": kinds["nat"], "rules_added": count["added"],
        "rules_changed": count["changed"], "rules_removed": count["removed"],
    }  # fmt: skip


def _plain(value: Any) -> Any:
    return list(value) if isinstance(value, tuple) else value


def _record(db: Session, rule_id: uuid.UUID, event: RuleEvent) -> None:
    event.id, event.rule_id, event.at, event.changes = uuid.uuid4(), rule_id, utcnow(), event.changes or {}
    db.add(event)


def _resolve(rule: PolicyRule, item: NormalizedRule, resolver: Resolver) -> None:
    scope = item.scope_external_id
    source = resolver.addresses(scope, item.sources, negate=item.negate_source)
    # A NAT rule is found by the address before and after translation.
    target = resolver.addresses(scope, item.destinations, negate=item.negate_destination)
    after = resolver.addresses(scope, item.translated_destinations)
    ports = resolver.ports(scope, item.services)
    found = (source.ranges, merge([*target.ranges, *after.ranges]), ports.ranges)
    digest = hashlib.sha256(repr(found).encode()).hexdigest()
    if rule.ranges_digest != digest:
        rule.ranges_digest = digest
        rule.source_ranges, rule.destination_ranges, rule.port_ranges = (_range_values(r) for r in found)
    rule.unresolved_addresses = sorted({*source.unresolved, *target.unresolved, *after.unresolved})
    rule.unresolved_services = list(ports.unresolved)


def _store_objects(db: Session, where: Where, integration_id: uuid.UUID, origin: str, policy: Policy) -> int:
    now = utcnow()
    by_external = {s.external_id: s.id for s in where.scopes.values()}
    known = {
        (o.scope_id, o.kind, o.name): o
        for o in db.scalars(select(PolicyObject).where(PolicyObject.integration_id == integration_id))
    }
    seen = set()
    for item in policy.objects:
        key: tuple[uuid.UUID, str, str] = (by_external[item.scope_external_id], item.kind, item.name)
        if key in seen:
            continue
        seen.add(key)
        row = known.get(key)
        if row is None:
            row = PolicyObject(
                integration_id=integration_id, scope_id=key[0], kind=item.kind, name=item.name, data_origin=origin
            )
            db.add(row)
        row.value, row.value_type, row.members = item.value, item.value_type, list(item.members)
        row.description, row.tags = item.description, list(item.tags)
        row.last_seen_at, row.removed_at = now, None
    for key, row in known.items():
        if key not in seen and row.removed_at is None:
            row.removed_at = now
    db.flush()
    return len(seen)


def _store_templates(db: Session, integration_id: uuid.UUID, origin: str, policy: Policy) -> int:
    now = utcnow()
    known = {
        (t.kind, t.name): t
        for t in db.scalars(select(PolicyTemplate).where(PolicyTemplate.integration_id == integration_id))
    }
    seen: dict[tuple[str, str], NormalizedTemplate] = {(t.kind, t.name): t for t in policy.templates}
    for key, item in seen.items():
        row = known.get(key)
        if row is None:
            row = PolicyTemplate(integration_id=integration_id, kind=item.kind, name=item.name, data_origin=origin)
            db.add(row)
        row.members, row.firewalls, row.description = list(item.members), list(item.firewalls), item.description
        row.last_seen_at, row.removed_at = now, None
    for key, row in known.items():
        if key not in seen and row.removed_at is None:
            row.removed_at = now
    db.flush()
    return len(seen)


def _store_hits(db: Session, where: Where, integration_id: uuid.UUID, readings: Reading) -> None:
    now = utcnow().isoformat()
    rules = list(
        db.scalars(
            select(PolicyRule).where(PolicyRule.integration_id == integration_id, PolicyRule.removed_at.is_(None))
        )
    )
    by_scope: dict[uuid.UUID, list[PolicyRule]] = defaultdict(list)
    for rule in rules:
        by_scope[rule.scope_id].append(rule)
    fresh: dict[uuid.UUID, dict[str, dict[str, Any]]] = defaultdict(dict)
    answered = {serial for (serial, _), found in readings.items() if found is not None}
    for firewall, scope_id, vsys in where.members:
        serial = firewall.external_id or ""
        found = readings.get((serial, vsys))
        if found is None:
            continue
        # A firewall reports a rule by name only. The name is looked up among the rules that reach this firewall.
        names: dict[tuple[str, str], list[PolicyRule]] = defaultdict(list)
        for place in where.chain(scope_id):
            for rule in by_scope[place]:
                if not rule.targets or (serial in rule.targets) != rule.target_negate:
                    names[(rule.kind, rule.name)].append(rule)
        for reading in found:
            matching = names.get((reading.kind, reading.rule_name), [])
            if len(matching) != 1:  # two rules with one name: guessing would show a wrong number
                continue
            mine = fresh[matching[0].id].setdefault(serial, {"count": 0, "last": None, "since": None, "read": now})
            mine["count"] += reading.count  # over the virtual systems of one firewall
            last = reading.last_hit_at.isoformat() if reading.last_hit_at else None
            mine["last"] = max(filter(None, (mine["last"], last)), default=None)
            since = reading.counting_since.isoformat() if reading.counting_since else None
            mine["since"] = max(filter(None, (mine["since"], since)), default=None)
    today, usage = utcnow().date(), []
    pairs = {f.external_id or "": f.ha_peer_external_id for f, _, _ in where.members if f.ha_peer_external_id}
    for rule in rules:
        reached = {f.external_id for f in where.firewalls(rule)}
        # A firewall that did not answer keeps its last reading, with the time it was taken.
        kept = {s: h for s, h in rule.hits.items() if s in reached and s not in answered}
        hits = kept | fresh.get(rule.id, {})
        new = gained_hits(
            {s: h["count"] for s, h in rule.hits.items()}, {s: h["count"] for s, h in hits.items()}, pairs
        )
        if new:
            usage.append({"rule_id": rule.id, "day": today, "gained": new})
        if hits != rule.hits:
            rule.hits = hits
        if hits:
            count, last = total_hits({s: (h["count"], h["last"]) for s, h in hits.items()}, pairs)
            rule.hit_count, rule.last_hit_at = count, _moment(last)
        else:
            rule.hit_count = rule.last_hit_at = None
    db.flush()
    for start in range(0, len(usage), 5_000):
        stmt = insert(RuleUsageDay).values(usage[start : start + 5_000])
        db.execute(
            stmt.on_conflict_do_update(
                index_elements=["rule_id", "day"], set_={"gained": RuleUsageDay.gained + stmt.excluded.gained}
            )
        )


def _moment(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _store_snapshot(db: Session, integration_id: uuid.UUID, policy: Policy) -> None:
    digest = hashlib.sha256(policy.document).hexdigest()
    latest = db.scalar(
        select(PolicySnapshot.sha256)
        .where(PolicySnapshot.integration_id == integration_id)
        .order_by(PolicySnapshot.taken_at.desc())
        .limit(1)
    )
    if latest != digest:
        db.add(
            PolicySnapshot(
                integration_id=integration_id, taken_at=utcnow(), sha256=digest, size=len(policy.document),
                rules=len(policy.rules), objects=len(policy.objects), content=gzip.compress(policy.document),
            )
        )  # fmt: skip


def purge(db: Session, *, history_days: int, snapshot_days: int) -> dict[str, int]:
    now = utcnow()
    events = db.execute(delete(RuleEvent).where(RuleEvent.at < now - timedelta(days=history_days)))
    db.execute(delete(RuleUsageDay).where(RuleUsageDay.day < (now - timedelta(days=history_days)).date()))
    newest = (
        select(PolicySnapshot.id)
        .ext(distinct_on(PolicySnapshot.integration_id))
        .order_by(PolicySnapshot.integration_id, PolicySnapshot.taken_at.desc())
    )
    old = db.execute(
        delete(PolicySnapshot).where(
            PolicySnapshot.taken_at < now - timedelta(days=snapshot_days), PolicySnapshot.id.not_in(newest)
        )
    )
    return {"rule_history": events.rowcount, "policy_snapshots": old.rowcount}  # type: ignore[attr-defined]


# -- queries


@dataclass(frozen=True)
class RuleFilter:
    q: str | None = None
    kind: str | None = None
    source: str | None = None
    destination: str | None = None
    port: str | None = None
    application: str | None = None
    include_any: bool = True
    integration: uuid.UUID | None = None
    scope: uuid.UUID | None = None
    firewall: uuid.UUID | None = None
    environment: str | None = None
    action: str | None = None
    enabled: bool | None = None
    usage: str | None = None
    expired: bool = False
    removed: bool = False


def _overlaps(column: Any, ranges: list[Numbers]) -> Any:
    return column.overlaps(MultiRange(_range_values(ranges)))


def _addressed(text: str, label: str) -> list[Numbers]:
    found = address_range(text)
    if found is None:
        raise Unprocessable(f"{label}: enter an address such as 10.1.2.3, 10.1.0.0/16 or 10.1.2.3-10.1.2.9.")
    return [found]


def _reaching(where: Where, firewalls: Iterable[Firewall]) -> Any:
    """Rules that at least one of these firewalls receives."""
    by_serial: dict[tuple[uuid.UUID, ...], set[str]] = defaultdict(set)
    wanted = {f.id: f.external_id or "" for f in firewalls}
    for firewall, scope_id, _ in where.members:
        if firewall.id in wanted:
            by_serial[tuple(where.chain(scope_id))].add(wanted[firewall.id])
    options = []
    for places, serials in by_serial.items():
        listed = sorted(serials)
        options.append(
            and_(
                PolicyRule.scope_id.in_(places),
                or_(
                    func.cardinality(PolicyRule.targets) == 0,
                    and_(not_(PolicyRule.target_negate), PolicyRule.targets.overlap(listed)),
                    and_(PolicyRule.target_negate, not_(PolicyRule.targets.contains(listed))),
                ),
            )
        )
    return or_(*options) if options else literal(False)


def reaches(db: Session, *, firewall: uuid.UUID | None, environment: str | None) -> Any:
    """A condition on PolicyRule: it applies to this firewall, or to a firewall in this environment."""
    where = Where.load(db)
    chosen = {
        m[0].id: m[0]
        for m in where.members
        if (not firewall or m[0].id == firewall) and (not environment or m[0].environment == environment)
    }
    return _reaching(where, chosen.values())


def filtered(db: Session, f: RuleFilter) -> Select[Any]:
    r = PolicyRule
    stmt = select(r).where(r.removed_at.is_not(None) if f.removed else r.removed_at.is_(None))
    if f.q:
        lists = (r.sources, r.destinations, r.services, r.applications, r.source_zones, r.destination_zones, r.tags)
        words = (r.name, r.uuid, r.description, r.owner, r.application_name)
        stmt = stmt.where(
            or_(
                *(c.icontains(f.q, autoescape=True) for c in words),
                *(func.array_to_string(c, "\n").icontains(f.q, autoescape=True) for c in lists),
            )
        )
    if f.source:
        stmt = stmt.where(_overlaps(r.source_ranges, _addressed(f.source, "Source address")))
        if not f.include_any:
            stmt = stmt.where(literal("any") != all_(r.sources))
    if f.destination:
        stmt = stmt.where(_overlaps(r.destination_ranges, _addressed(f.destination, "Destination address")))
        if not f.include_any:
            stmt = stmt.where(literal("any") != all_(r.destinations))
    if f.port:
        ports = port_ranges(f.port)
        if ports is None:
            raise Unprocessable("Port: enter a port such as 443, tcp/443, udp/53 or 8000-8100.")
        stmt = stmt.where(_overlaps(r.port_ranges, ports))
        if not f.include_any:
            stmt = stmt.where(literal("any") != all_(r.services))
    if f.application:
        named = func.array_to_string(r.applications, "\n").icontains(f.application, autoescape=True)
        everything = and_(r.kind == "security", literal("any") == any_(r.applications))
        stmt = stmt.where(or_(named, everything) if f.include_any else named)
    if f.kind:
        stmt = stmt.where(r.kind == f.kind)
    if f.integration:
        stmt = stmt.where(r.integration_id == f.integration)
    if f.scope:
        stmt = stmt.where(r.scope_id == f.scope)
    if f.firewall or f.environment:
        stmt = stmt.where(reaches(db, firewall=f.firewall, environment=f.environment))
    if f.action == "allow":
        stmt = stmt.where(r.action == "allow")
    elif f.action == "deny":
        stmt = stmt.where(r.kind == "security", r.action != "allow")
    if f.enabled is not None:
        stmt = stmt.where(r.enabled.is_(f.enabled))
    if f.usage == "never":
        stmt = stmt.where(r.hit_count == 0)
    elif f.usage == "used":
        stmt = stmt.where(r.hit_count > 0)
    elif f.usage == "unknown":
        stmt = stmt.where(r.hit_count.is_(None))
    if f.expired:
        stmt = stmt.where(r.expires_on < utcnow().date())
    return stmt


def list_rules(db: Session, params: PageParams, f: RuleFilter) -> Any:
    return paginate(db, filtered(db, f), params, PolicyRule.sort_key, PolicyRule.id, ascending=True)


def count_rules(db: Session, f: RuleFilter) -> int:
    return db.scalar(select(func.count()).select_from(filtered(db, f).subquery())) or 0


def export_rules(db: Session, f: RuleFilter) -> list[PolicyRule]:
    return list(db.scalars(filtered(db, f).order_by(PolicyRule.sort_key, PolicyRule.id)).unique())


def get_rule(db: Session, rule_id: uuid.UUID, *, lock: bool = False) -> PolicyRule:
    stmt = select(PolicyRule).where(PolicyRule.id == rule_id)
    row = db.scalar(stmt.with_for_update(of=PolicyRule) if lock else stmt)
    if row is None:
        raise NotFound("This rule does not exist.")
    return row


def history(db: Session, rule_id: uuid.UUID, params: PageParams) -> Any:
    get_rule(db, rule_id)
    return paginate(db, select(RuleEvent).where(RuleEvent.rule_id == rule_id), params, RuleEvent.at, RuleEvent.id)


def edit_details(
    db: Session, principal: Principal, rule_id: uuid.UUID, expected: int,
    *, owner: str | None, application_name: str | None, expires_on: date | None,
    business_justification: str | None,
) -> PolicyRule:  # fmt: skip
    """Who a rule belongs to. Kept in the Hub only: nothing is written to the firewall."""
    rule = get_rule(db, rule_id, lock=True)
    identity.needs_scope(principal, rule.scope_id)
    check_version(rule.revision, expected)
    after = {"owner": owner, "application_name": application_name, "expires_on": expires_on,
        "business_justification": business_justification,
    }  # fmt: skip
    changes = {
        k: {"before": _json(getattr(rule, k)), "after": _json(v)} for k, v in after.items() if getattr(rule, k) != v
    }
    if changes:
        for k, v in after.items():
            setattr(rule, k, v)
        rule.revision += 1
        event = RuleEvent(kind="details", changes=changes, actor=principal.display_name)
        _record(db, rule.id, event)
        identity.record(
            db, principal, "rule.details_update", resource_type="rule", resource_id=rule.id,
            details={"rule": rule.name, "changes": changes},
        )  # fmt: skip
        db.commit()
    return rule


def _json(value: Any) -> Any:
    return value.isoformat() if isinstance(value, date) else value


def usage_by_day(db: Session, rule_id: uuid.UUID, since: date) -> list[RuleUsageDay]:
    get_rule(db, rule_id)
    stmt = select(RuleUsageDay).where(RuleUsageDay.rule_id == rule_id, RuleUsageDay.day >= since)
    return list(db.scalars(stmt.order_by(RuleUsageDay.day)))


def summary(db: Session) -> dict[str, int]:
    r = PolicyRule
    row = db.execute(
        select(
            func.count().filter(r.kind == "security"),
            func.count().filter(r.kind == "nat"),
            func.count().filter(not_(r.enabled)),
            func.count().filter(r.hit_count == 0, r.enabled),
            func.count().filter(r.expires_on < utcnow().date()),
            func.count().filter(func.cardinality(r.unresolved_addresses) > 0),
            func.count().filter(func.cardinality(r.unresolved_services) > 0),
            func.count().filter(r.data_origin != "live"),
        ).where(r.removed_at.is_(None))
    ).one()
    names = (
        "security", "nat", "disabled", "never_hit", "expired", "unresolved_addresses", "unresolved_services",
        "simulated",
    )  # fmt: skip
    return dict(zip(names, row, strict=True))


def search(db: Session, q: str, limit: int) -> list[PolicyRule]:
    ranges = address_range(q)
    stmt = select(PolicyRule).where(PolicyRule.removed_at.is_(None))
    if ranges:  # an address finds the rules that name it, not every rule with "any"
        stmt = stmt.where(
            or_(
                and_(_overlaps(PolicyRule.source_ranges, [ranges]), literal("any") != all_(PolicyRule.sources)),
                and_(
                    _overlaps(PolicyRule.destination_ranges, [ranges]),
                    literal("any") != all_(PolicyRule.destinations),
                ),
            )
        )
    else:
        stmt = stmt.where(or_(PolicyRule.name.icontains(q, autoescape=True), PolicyRule.uuid == q.lower()))
    return list(db.scalars(stmt.order_by(PolicyRule.sort_key).limit(limit)).unique())


def list_objects(db: Session, params: PageParams, *, q: str | None, kind: str | None, scope: uuid.UUID | None) -> Any:
    o = PolicyObject
    stmt = select(o).where(o.removed_at.is_(None))
    if q:
        stmt = stmt.where(
            or_(
                o.name.icontains(q, autoescape=True),
                o.value.icontains(q, autoescape=True),
                o.description.icontains(q, autoescape=True),
                func.array_to_string(o.members, "\n").icontains(q, autoescape=True),
            )
        )
    if kind:
        stmt = stmt.where(o.kind == kind)
    if scope:
        stmt = stmt.where(o.scope_id == scope)
    return paginate(db, stmt, params, o.name, o.id, ascending=True)


def objects_named(db: Session, rule: PolicyRule) -> dict[str, dict[str, PolicyObject]]:
    """The object behind each name in a rule: the nearest one, seen from the rule's scope."""
    chain = Where.load(db, rule.integration_id).chain(rule.scope_id)
    names = {*rule.sources, *rule.destinations, *rule.services, *rule.translated_sources, *rule.translated_destinations}
    rows = db.scalars(
        select(PolicyObject).where(
            PolicyObject.scope_id.in_(chain), PolicyObject.name.in_(names), PolicyObject.removed_at.is_(None)
        )
    )
    found: dict[str, dict[str, PolicyObject]] = {"address": {}, "service": {}}
    for row in sorted(rows, key=lambda o: chain.index(o.scope_id), reverse=True):
        found["address" if row.kind.startswith("address") else "service"][row.name] = row
    return found


def list_templates(db: Session) -> list[PolicyTemplate]:
    return list(
        db.scalars(
            select(PolicyTemplate)
            .where(PolicyTemplate.removed_at.is_(None))
            .order_by(PolicyTemplate.kind.desc(), PolicyTemplate.name)
        )
    )


def firewalls_by_serial(db: Session, serials: set[str]) -> dict[str, Firewall]:
    rows = db.scalars(select(Firewall).where(Firewall.external_id.in_(serials), Firewall.removed_at.is_(None)))
    return {f.external_id or "": f for f in rows.unique()}


def list_snapshots(db: Session, params: PageParams, integration: uuid.UUID | None) -> Any:
    stmt = select(PolicySnapshot)
    if integration:
        stmt = stmt.where(PolicySnapshot.integration_id == integration)
    return paginate(db, stmt, params, PolicySnapshot.taken_at, PolicySnapshot.id)


def snapshot_content(db: Session, principal: Principal, snapshot_id: uuid.UUID) -> tuple[PolicySnapshot, bytes]:
    row = db.scalar(
        select(PolicySnapshot).where(PolicySnapshot.id == snapshot_id).options(undefer(PolicySnapshot.content))
    )
    if row is None:
        raise NotFound("This snapshot does not exist.")
    identity.record(
        db, principal, "data.export", resource_type="policy_snapshot", resource_id=row.id,
        details={"integration": row.integration.name, "sha256": row.sha256},
    )  # fmt: skip
    db.commit()
    return row, gzip.decompress(row.content)
