"""Validates every network rule of a ticket: gathers the facts, runs the checks, keeps the report."""

import re
import socket
import uuid
from collections import Counter
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as TooSlow
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Any

import structlog
from pydantic import ValidationError
from sqlalchemy import or_, select, update
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.concurrency import check_version
from app.core.db import utcnow
from app.core.errors import Conflict, NotFound
from app.modules.access import visibility
from app.modules.assessment import application as assessment
from app.modules.assessment.domain import Context, Detection, RuleFacts, contains, everything, overlaps
from app.modules.identity import application as identity
from app.modules.identity.domain import Principal
from app.modules.network import application as network
from app.modules.network.path import INTERNET, Path, rng, service_ranges, trace
from app.modules.policies.application import Where
from app.modules.policies.domain import address_range, merge
from app.modules.settings import application as settings
from app.modules.tickets.domain import VALIDATED
from app.modules.tickets.infrastructure import Ticket, TicketEvent, TicketRule
from app.modules.tickets.rules import Traffic, relations
from app.modules.validation.domain import Facts, Policy, PolicyState, Standards, check, overall, path_status
from app.modules.validation.infrastructure import RuleValidation, StandardsVersion

log = structlog.get_logger(__name__)
MAX_COMBINATIONS = 50
_LOOKUP_SECONDS = 5
_BROAD = (
    "any-any", "inbound-unrestricted", "outbound-unrestricted", "public-ssh", "public-rdp", "broad-source",
    "broad-destination", "unnecessary-service", "excessive-permissions",
)  # fmt: skip


# -- the standards


def standards(db: Session) -> tuple[Standards, StandardsVersion | None]:
    row = db.scalar(select(StandardsVersion).order_by(StandardsVersion.version.desc()).limit(1))
    if row is None:
        return Standards(), None
    try:
        return Standards.model_validate(row.content), row
    except ValidationError:
        # Written by another version of the Hub. Unset standards answer "unable to verify", which is safe.
        log.error("standards_not_readable", version=row.version)
        return Standards(), row


def versions(db: Session) -> list[StandardsVersion]:
    return list(db.scalars(select(StandardsVersion).order_by(StandardsVersion.version.desc()).limit(100)))


def save_standards(
    db: Session, principal: Principal, expected: int, content: Standards, comment: str
) -> StandardsVersion:
    before, row = standards(db)
    current = row.version if row else 0
    check_version(current, expected)
    made = StandardsVersion(
        version=current + 1, content=content.model_dump(mode="json"), comment=comment, created_by_id=principal.user_id
    )
    db.add(made)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise Conflict("Someone else just saved this. Reload the page.", code="version_conflict") from exc
    old, new = before.model_dump(mode="json"), made.content
    identity.record(
        db, principal, "standards.update", resource_type="standards", resource_id=made.version,
        details={"comment": comment, "changes": {k: {"before": old[k], "after": v} for k, v in new.items() if old[k] != v}},
    )  # fmt: skip
    mark(db)
    db.commit()
    return made


# -- what has to be validated again


def mark(db: Session, *, origin: str | None = None, ticket_id: uuid.UUID | None = None) -> None:
    """Something that the results rest on has changed. Work that is further along is not touched here."""
    t = Ticket
    wanted = [
        t.first_read_at.is_not(None),
        or_(t.status.in_(VALIDATED), t.status_before_hold.in_(VALIDATED)),
    ]
    if origin:
        wanted.append(t.data_origin == origin)
    if ticket_id:
        wanted.append(t.id == ticket_id)
    db.execute(
        update(t)
        .where(*wanted)
        .values(validation_state="waiting", validation_wanted_at=utcnow())
        .execution_options(synchronize_session=False)
    )


def mark_old(db: Session) -> None:
    """Dates pass and readings get old without anything else changing, so each result lasts a day."""
    due = Ticket.validated_at < utcnow() - timedelta(days=1), Ticket.validation_state == "done"
    open_ = or_(Ticket.status.in_(VALIDATED), Ticket.status_before_hold.in_(VALIDATED))
    db.execute(
        update(Ticket)
        .where(*due, open_)
        .values(validation_state="waiting", validation_wanted_at=utcnow())
        .execution_options(synchronize_session=False)
    )
    db.commit()


def request(db: Session, principal: Principal, ticket: Ticket) -> None:
    if ticket.first_read_at is None:
        raise Conflict("The ticket has not been read yet.", code="not_read")
    if ticket.status not in VALIDATED and ticket.status_before_hold not in VALIDATED:
        raise Conflict("This ticket is past the validation.", code="wrong_status")
    mark(db, ticket_id=ticket.id)
    identity.record(
        db, principal, "ticket.validate", resource_type="ticket", resource_id=ticket.id,
        details={"ticket": ticket.number},
    )  # fmt: skip
    db.commit()


# -- the run


Lookup = Callable[[str], list[str]]


def look_up(name: str) -> list[str]:
    return list(dict.fromkeys(str(a[4][0]) for a in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)))


@dataclass
class _Ground:
    """Loaded once for a run: all tickets are judged by the same state of the network."""

    standards: Standards
    version: int
    networks: dict[str, network.Loaded]
    policies: dict[str, list[RuleFacts]]
    checks: list[assessment.Configured]
    context: Context
    where: Where
    internet_zone: str
    names: dict[str, Sequence[str] | str] = field(default_factory=dict)


def _ground(db: Session, origins: set[str]) -> _Ground:
    content, row = standards(db)
    where = Where.load(db)
    zones = [z.strip().lower() for z in settings.get_value(db, "assessment.internet_zones").split(",") if z.strip()]
    origin_of = {k: s.data_origin for k, s in where.scopes.items()}
    policies: dict[str, list[RuleFacts]] = {o: [] for o in origins}
    for rule, _ in assessment.load_facts(db, where):
        origin = origin_of.get(rule.chain[0], "")
        if rule.kind == "security" and rule.enabled and origin in policies:
            policies[origin].append(rule)
    for listed in policies.values():
        listed.sort(key=lambda r: r.order)
    return _Ground(
        content, row.version if row else 0, {o: network.load(db, o, where) for o in origins}, policies,
        [c for c in assessment.configured(db) if c.check.code in _BROAD and c.enabled],
        Context(now=utcnow(), internet_zones=frozenset(zones)), where, zones[0] if zones else "untrust",
    )  # fmt: skip


def run(db: Session, integration_id: uuid.UUID) -> dict[str, Any]:
    waiting = select(Ticket.id, Ticket.data_origin).where(
        Ticket.integration_id == integration_id, Ticket.validation_state == "waiting"
    )
    todo = db.execute(waiting.order_by(Ticket.validation_wanted_at, Ticket.id)).all()
    found: Counter[str] = Counter()
    if todo:
        ground = _ground(db, {t.data_origin for t in todo})
        for ticket_id, _ in todo:
            try:
                _validate(db, ticket_id, ground, found)
            except Exception:
                # One ticket must not keep the others waiting, and must not come back every minute.
                db.rollback()
                log.exception("validation_failed", ticket_id=str(ticket_id))
                _gave_up(db, ticket_id)
                found["broken"] += 1
    return {"tickets": len(todo), **{k: found[k] for k in ("pass", "warning", "fail", "unverified", "broken")}}


def _gave_up(db: Session, ticket_id: uuid.UUID) -> None:
    """Without a result, the ticket counts as not validated."""
    row = db.scalar(select(Ticket).where(Ticket.id == ticket_id).with_for_update(of=Ticket))
    if row is None:
        return
    row.validation_state, row.validation_counts = "failed", {}
    _move(row, "pending_validation")
    db.execute(
        update(TicketRule)
        .where(TicketRule.ticket_id == ticket_id)
        .values(validation_status=None, path_status=None)
        .execution_options(synchronize_session=False)
    )
    db.commit()


def _move(row: Ticket, status: str) -> None:
    if row.status in VALIDATED:
        row.status = status
    elif row.status_before_hold in VALIDATED:
        row.status_before_hold = status


def _validate(db: Session, ticket_id: uuid.UUID, ground: _Ground, found: Counter[str]) -> None:
    started = utcnow()
    ticket = db.scalar(select(Ticket).where(Ticket.id == ticket_id).execution_options(populate_existing=True))
    if ticket is None:
        return
    rules = list(
        db.scalars(
            select(TicketRule)
            .where(TicketRule.ticket_id == ticket.id, TicketRule.removed_at.is_(None))
            .order_by(TicketRule.number)
            .execution_options(populate_existing=True)
        )
    )
    same = _duplicates(db, ticket, rules)
    revision = ticket.revision
    db.commit()  # names may be looked up now, and that can take a while
    reports = {}
    for rule in rules:
        facts = _facts(rule, ticket, ground, same.get(rule.id, ()))
        results = check(facts, ground.standards)
        reports[rule.id] = (results, facts.paths, overall(results), path_status(facts.paths))

    row = db.scalar(
        select(Ticket)
        .where(Ticket.id == ticket_id)
        .with_for_update(of=Ticket)
        .execution_options(populate_existing=True)
    )
    if row is None or row.revision != revision or (row.validation_wanted_at and row.validation_wanted_at > started):
        db.rollback()  # changed in the meantime: the next round looks at it again
        return
    latest = _latest(db, [r.id for r in rules])
    now = utcnow()
    counts: Counter[str] = Counter()
    for rule in rules:
        results, paths, status, way = reports[rule.id]
        listed = [asdict(r) for r in results]
        ways = [network.describe(p) for p in paths]
        last = latest.get(rule.id)
        if last and (last.results, last.paths, last.rule_digest) == (listed, ways, rule.digest):
            last.confirmed_at, last.standards_version = now, ground.version
        else:
            db.add(
                RuleValidation(
                    id=uuid.uuid4(), rule_id=rule.id, at=now, confirmed_at=now, rule_digest=rule.digest,
                    standards_version=ground.version, status=status, path_status=way, results=listed, paths=ways,
                )
            )  # fmt: skip
        rule.validation_status, rule.path_status, rule.validated_at = status, way, now
        counts[status] += 1
    found.update(counts)
    before = (row.validation_counts, row.status_before_hold or row.status)
    row.validation_state, row.validated_at, row.validation_counts = "done", now, dict(counts)
    outcome = _outcome(row, counts)
    _move(row, outcome)
    if before != (row.validation_counts, outcome):
        db.add(TicketEvent(id=uuid.uuid4(), ticket_id=row.id, kind="validated", direction="hub", detail=_said(counts)))
    db.commit()


_WORDS = {"pass": "passed", "warning": "with a warning", "unverified": "cannot be verified", "fail": "failed"}


def _said(counts: Counter[str]) -> str:
    return "Rules: " + (", ".join(f"{counts[k]} {w}" for k, w in _WORDS.items() if counts[k]) or "none")


def _outcome(ticket: Ticket, counts: Counter[str]) -> str:
    """A ticket is only as good as its weakest rule."""
    if counts["fail"] or ticket.missing or ticket.problems or not ticket.rule_count:
        return "validation_failed"
    # Nobody could tell: neither passed nor failed. A person has to look.
    return "pending_validation" if counts["unverified"] else "validation_passed"


def _latest(db: Session, ids: list[uuid.UUID]) -> dict[uuid.UUID, RuleValidation]:
    v = RuleValidation
    stmt = select(v).where(v.rule_id.in_(ids)).ext(distinct_on(v.rule_id)).order_by(v.rule_id, v.at.desc(), v.id)
    return {r.rule_id: r for r in db.scalars(stmt)}


def _duplicates(db: Session, ticket: Ticket, rules: list[TicketRule]) -> dict[uuid.UUID, tuple[str, ...]]:
    clear = [r for r in rules if r.entry == "complete"]
    words = {"duplicate": "Same traffic as rule", "covered": "Covered by rule"}
    near = relations([Traffic(r.id, r.sources, r.destinations, r.fqdns, r.services) for r in clear])
    number = {r.id: r.number for r in rules}
    result: dict[uuid.UUID, list[str]] = {
        r.id: [f"{words[kind]} {number[other]}" for other, kind in near[r.id] if kind in words]  # type: ignore[index]
        for r in clear
    }
    others = db.execute(
        select(TicketRule.fingerprint, Ticket.number)
        .join(Ticket, Ticket.id == TicketRule.ticket_id)
        .where(
            TicketRule.fingerprint.in_({r.fingerprint for r in clear}), TicketRule.removed_at.is_(None),
            Ticket.id != ticket.id, Ticket.data_origin == ticket.data_origin,
            Ticket.status.not_in(("deployment_successful", "rolled_back", "rejected")),
        )
        .distinct()
        .order_by(Ticket.number)
    ).all()  # fmt: skip
    for r in clear:
        result[r.id] += [f"Same traffic in {n}" for mark, n in others if mark == r.fingerprint]
    return {k: tuple(v) for k, v in result.items()}


def _facts(rule: TicketRule, ticket: Ticket, ground: _Ground, duplicates: Sequence[str]) -> Facts:
    resolved = {n: _resolve(n, ground) for n in rule.fqdns}
    # An empty justification is a finding of its own, and no reason to skip everything else.
    complete = not rule.problems and not [m for m in rule.missing if m != "Technical Justification"]
    paths = _paths(rule, resolved, ground.networks[ticket.data_origin]) if complete else []
    known = ground.networks[ticket.data_origin]
    return Facts(
        complete=complete,
        trouble=(*(f"{m} is missing" for m in rule.missing if m != "Technical Justification"), *rule.problems),
        services=tuple(rule.services), fqdns=tuple(rule.fqdns), resolved=resolved, paths=paths,
        environment=ticket.environment, ssl_bypass=rule.ssl_bypass, justification=rule.justification,
        start_on=ticket.start_on, end_on=ticket.end_on, duplicates=tuple(duplicates),
        breadth=_breadth(rule, resolved, paths, ground) if complete else (),
        policies=_policies(rule, paths, known, ground.policies[ticket.data_origin], ground.where) if complete else (),
        now=ground.context.now,
    )  # fmt: skip


def _resolve(name: str, ground: _Ground) -> Sequence[str] | str:
    if name.startswith("*."):
        return "A wildcard stands for many names, so it has no address."
    if not ground.standards.resolve_names:
        return "Looking up names is switched off."
    if name not in ground.names:
        pool = ThreadPoolExecutor(1)
        try:
            found = pool.submit(look_up, name).result(timeout=_LOOKUP_SECONDS)
            ground.names[name] = sorted(a for a in found if address_range(a))[:16] or "The name has no address."
        except TooSlow:
            ground.names[name] = "The name server did not answer in time."
        except OSError:
            ground.names[name] = "The name does not exist, or the name server cannot be reached."
        finally:
            pool.shutdown(wait=False)
    return ground.names[name]


def _paths(rule: TicketRule, resolved: dict[str, Sequence[str] | str], known: network.Loaded) -> list[Path]:
    targets = list(rule.destinations)
    lost = [(n, why) for n, why in resolved.items() if isinstance(why, str)]
    for answer in resolved.values():
        if not isinstance(answer, str):
            # The map has no IPv6 routes, and a name usually has both kinds of address.
            targets += [a for a in answer if ":" not in a] or list(answer)
    if len(rule.sources) * (len(targets) + len(lost)) > MAX_COMBINATIONS:
        return [
            Path(
                ", ".join(rule.sources[:3]),
                ", ".join(targets[:3]),
                "unknown",
                f"The rule has more than {MAX_COMBINATIONS} pairs of source and destination. Split it.",
            )
        ]
    paths = [p for s in rule.sources for d in dict.fromkeys(targets) for p in trace(known.map, s, d, rule.services)]
    for name, _ in lost:
        for s in rule.sources:
            # The source can still be placed, although nobody knows where the traffic goes.
            place = next((p.source_place for p in trace(known.map, s, s, rule.services)), {})
            paths.append(Path(s, name, "unknown", f"{name} has no address that the Hub knows.", source_place=place))
    return paths


def _breadth(
    rule: TicketRule, resolved: dict[str, Sequence[str] | str], paths: list[Path], ground: _Ground
) -> list[tuple[str, str, str, str]]:
    def zone(p: Path, side: str) -> str:
        place = p.source_place if side == "source" else p.destination_place
        if place.get("cloud") == INTERNET:
            return ground.internet_zone
        if not p.gateways:
            return "not known"
        return str(p.gateways[0]["entry_zone"] if side == "source" else p.gateways[-1]["exit_zone"])

    addresses = [*rule.destinations, *(a for r in resolved.values() if not isinstance(r, str) for a in r)]
    if not addresses:
        return []
    sources = [(None, None)] if "any" in rule.sources else merge(rng(s) for s in rule.sources)
    destinations = [(None, None)] if "any" in addresses else merge(rng(a) for a in addresses)
    ports, icmp = service_ranges(rule.services)
    facts = RuleFacts(
        id="new", name="The requested access", order="1",
        source_zones=frozenset(zone(p, "source") for p in paths) or frozenset({"not known"}),
        destination_zones=frozenset(zone(p, "destination") for p in paths) or frozenset({"not known"}),
        sources=tuple(rule.sources), destinations=tuple(addresses), source_text=lambda: sources,
        destination_text=lambda: destinations, port_text=lambda: ports,
        # The ticket names no application. The port says what is meant.
        applications=frozenset({"ping"}) if icmp and not ports else frozenset({"any"}),
        services=frozenset({"any"} if "any" in rule.services else {s.replace("/", "-") for s in rule.services}),
        description=rule.justification,
    )  # fmt: skip
    found = []
    for c in ground.checks:
        answer = c.check.run(facts, ground.context, c.params)
        if isinstance(answer, Detection):
            level = "fail" if c.severity == "critical" else "warning"
            found.append((level, c.check.title, answer.reason, c.check.remediation))
    return sorted(found)


def _policies(
    rule: TicketRule, paths: list[Path], known: network.Loaded, policies: list[RuleFacts], where: Where
) -> list[Policy]:
    """Asks each firewall on the way what its rules say today, in the order in which it reads them."""
    worst_first: list[PolicyState] = ["partly", "unclear", "blocked", "none", "narrower", "allowed"]
    found: dict[tuple[str, str, str], list[tuple[Any, Any]]] = {}
    for p in paths:
        for g in p.gateways if p.status == "complete" else ():
            # NAT decides about the destination first, but rules are written for the original address.
            pair = (rng(p.source), rng(p.destination))
            found.setdefault((g["id"], g["entry_zone"], g["exit_zone"]), []).append(pair)
    ports, icmp = service_ranges(rule.services)
    result = []
    for (gateway_id, entry, leave), pairs in found.items():
        members = known.firewalls[gateway_id]
        names = {f.hostname for f in members}
        scopes = {place for m in members[0].memberships for place in where.chain(m.scope_id)}
        mine = [r for r in policies if r.chain[0] in scopes and names & set(r.firewalls)]
        answers = [_ask(mine, entry, leave, source, destination, ports, icmp) for source, destination in pairs]
        name = " and ".join(f.hostname for f in members)
        worst = min(answers, key=lambda a: worst_first.index(a[0]))
        decided = worst[1]
        result.append(
            Policy(
                name,
                worst[0],
                decided.name if decided else "",
                decided.scope if decided else "",
                tuple(sorted(decided.applications)) if decided else (),
            )
        )
    return result


def _ask(
    rules: list[RuleFacts], entry: str, leave: str, source: Any, destination: Any, ports: Any, icmp: bool
) -> tuple[PolicyState, RuleFacts | None]:
    touched: tuple[PolicyState, RuleFacts] | None = None
    for r in rules:
        if not ({"any", entry} & r.source_zones and {"any", leave} & r.destination_zones):
            continue
        if not (overlaps(r.source, [source]) and overlaps(r.destination, [destination])):
            if r.unresolved_addresses and not r.negated and touched is None and r.action == "allow":
                touched = ("unclear", r) if not r.any_source else touched
            continue
        every = contains(r.source, [source]) and contains(r.destination, [destination])
        open_ports = contains(r.ports, ports) and (not icmp or "any" in r.services)
        if not open_ports and not overlaps(r.ports, ports) and not r.unresolved_services:
            continue
        if every and open_ports and not r.conditions:
            if r.action == "allow":
                if touched:
                    return touched
                return ("allowed" if r.any_application else "narrower"), r
            if everything(r.source) and everything(r.destination) and "any" in r.services:
                return touched or ("none", None)  # the clean-up rule at the end
            return touched or ("blocked", r)
        touched = touched or ("partly", r)
    return touched or ("none", None)


# -- reading the results


def report(db: Session, rule_id: uuid.UUID) -> RuleValidation | None:
    return _latest(db, [rule_id]).get(rule_id)


def reports(db: Session, ids: list[uuid.UUID]) -> dict[uuid.UUID, RuleValidation]:
    return _latest(db, ids)


def rule_of(db: Session, ticket: Ticket, number: int) -> TicketRule:
    row = db.scalar(select(TicketRule).where(TicketRule.ticket_id == ticket.id, TicketRule.number == number))
    if row is None:
        raise NotFound("This rule does not exist.")
    return row


def history(db: Session, rule_id: uuid.UUID) -> list[RuleValidation]:
    stmt = select(RuleValidation).where(RuleValidation.rule_id == rule_id)
    return list(db.scalars(stmt.order_by(RuleValidation.at.desc(), RuleValidation.id).limit(50)))


@dataclass(frozen=True)
class Report:
    status: str
    path_status: str
    at: datetime
    confirmed_at: datetime
    standards_version: int
    results: list[dict[str, Any]]
    paths: list[dict[str, Any]]
    # Something was left out, because this user does not see every firewall.
    limited: bool


_HIDDEN = "a firewall outside your device groups"


def for_reader(db: Session, principal: Principal, rows: Sequence[RuleValidation]) -> dict[uuid.UUID, Report]:
    """The reports are made from everything the Hub knows. A limited user gets them without what is hidden elsewhere."""
    hidden = visibility.hidden_firewalls(db) if principal.limited else []
    ids = {str(f.id) for f in hidden}
    names = sorted({n for f in hidden for n in (f.hostname, f.external_id) if n}, key=len, reverse=True)
    words = re.compile("|".join(map(re.escape, names))) if names else None
    seen = set(db.scalars(select(Ticket.number))) if principal.limited else set()
    return {r.rule_id: _for_reader(r, ids, words, seen if principal.limited else None) for r in rows}


def _for_reader(r: RuleValidation, ids: set[str], words: re.Pattern[str] | None, seen: set[str] | None) -> Report:
    def clean(value: Any) -> Any:
        if isinstance(value, str):
            return words.sub(_HIDDEN, value) if words else value
        if isinstance(value, list):
            return [clean(v) for v in value]
        return {k: clean(v) for k, v in value.items()} if isinstance(value, dict) else value

    results, paths = clean(r.results), clean(r.paths)
    touched = any(g["id"] in ids for p in paths for g in p["gateways"]) or results != r.results or paths != r.paths
    if touched:
        for p in paths:
            for g in p["gateways"]:
                if g["id"] in ids:
                    g.update(name=_HIDDEN, entry="", entry_zone="", exit="", exit_zone="", nat=[], route="")
            # What stands between two hops of a hidden firewall, such as its address translation, goes as well.
            p["hops"] = [h for h in p["hops"] if not (h["kind"] == "nat" and h["source"] == _HIDDEN)]
            for h in p["hops"]:
                if h["gateway"] in ids:
                    h.update(title="A firewall outside your device groups", detail="", source="")
            for place in (p["source_place"], p["destination_place"]):
                place.pop("zone", None)
        for x in results:
            if x["about_firewalls"]:
                x["observed"] = "This depends on firewalls outside your device groups."
    for x in results:
        if x["code"] == "duplicates" and seen is not None:
            parts = [
                "Same traffic in another ticket"
                if (m := re.match(r"Same traffic in (\S+)", t)) and m[1] not in seen
                else t
                for t in x["observed"].split("; ")
            ]
            x["observed"] = "; ".join(dict.fromkeys(parts))
    return Report(r.status, r.path_status, r.at, r.confirmed_at, r.standards_version, results, paths, touched)
