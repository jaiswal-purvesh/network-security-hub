"""Runs the checks and keeps the findings. The checks themselves are in checks.py."""

import hashlib
import re
import uuid
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from functools import lru_cache, partial
from typing import Any

import structlog
from pydantic import BaseModel, ValidationError
from sqlalchemy import Select, Text, and_, cast, delete, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.concurrency import check_version
from app.core.db import utcnow
from app.core.errors import NotFound, Unprocessable
from app.core.pagination import PageParams, paginate
from app.modules.access import application as access
from app.modules.assessment.checks import CHECKS
from app.modules.assessment.domain import SEVERITIES, Check, Context, Detection, RuleFacts, Usage, usage
from app.modules.assessment.domain import Counter as HitCounter
from app.modules.assessment.infrastructure import (
    ACTIVE,
    AssessmentRun,
    CheckSetting,
    Finding,
    FindingEvent,
    RuleUsageState,
)
from app.modules.identity import application as identity
from app.modules.identity.domain import Principal
from app.modules.integrations.infrastructure import Integration
from app.modules.notifications import application as notifications
from app.modules.policies import application as policies
from app.modules.policies.application import RuleFilter, Where
from app.modules.policies.domain import Range
from app.modules.policies.infrastructure import PolicyRule, RuleEvent, RuleUsageDay
from app.modules.settings import application as settings
from app.modules.settings.infrastructure import SystemSetting

log = structlog.get_logger(__name__)
WINDOWS = (30, 60, 90, 180)
_NOT_MORE_OFTEN_THAN = timedelta(minutes=2)
_CONDITIONS = ("source-user", "category", "schedule", "source-hip", "destination-hip", "hip-profiles")


# -- configuration


@dataclass(frozen=True)
class Configured:
    check: Check
    enabled: bool
    severity: str
    params: BaseModel
    revision: int  # 0 when nobody changed it


def configured(db: Session) -> list[Configured]:
    saved = {s.code: s for s in db.scalars(select(CheckSetting))}
    result = []
    for code, check in CHECKS.items():
        row = saved.get(code)
        try:
            params = check.params.model_validate(row.params if row else {})
        except ValidationError:
            # Saved by an older version with other parameters. The defaults are safer than no check.
            log.warning("check_parameters_ignored", check=code)
            params = check.params()
        result.append(
            Configured(
                check, row.enabled if row else True, row.severity if row else check.severity, params,
                row.revision if row else 0,
            )
        )  # fmt: skip
    return result


def configure(
    db: Session, principal: Principal, code: str, expected: int, *, enabled: bool, severity: str, params: dict[str, Any]
) -> Configured:
    check = CHECKS.get(code)
    if check is None:
        raise NotFound("This check does not exist.")
    before = next(c for c in configured(db) if c.check.code == code)
    check_version(before.revision, expected)
    try:
        clean = check.params.model_validate(params)
    except ValidationError as exc:
        first = exc.errors()[0]
        raise Unprocessable(
            f"{'.'.join(map(str, first['loc'][:1]))}: {first['msg'].removeprefix('Value error, ')}"
        ) from exc
    values = {"enabled": enabled, "severity": severity, "params": clean.model_dump(), "revision": expected + 1}
    stmt = insert(CheckSetting).values(code=code, updated_at=utcnow(), **values)
    db.execute(stmt.on_conflict_do_update(index_elements=["code"], set_=values | {"updated_at": utcnow()}))
    identity.record(
        db, principal, "check.update", resource_type="check", resource_id=code,
        details={
            "before": {"enabled": before.enabled, "severity": before.severity, "params": before.params.model_dump()},
            "after": {k: v for k, v in values.items() if k != "revision"},
        },
    )  # fmt: skip
    db.commit()
    return Configured(check, enabled, severity, clean, expected + 1)


# -- reading the rules


@lru_cache(maxsize=50_000)
def ranges_from_text(text: str) -> tuple[Range, ...]:
    """PostgreSQL writes a multirange as {[1,5),(,)}."""
    return tuple(
        (int(a) if a else None, int(b) if b else None) for a, b in re.findall(r"[\[(](-?\d*),(-?\d*)[\])]", text)
    )


def load_facts(db: Session, where: Where) -> Iterator[tuple[RuleFacts, str]]:
    r = PolicyRule
    used = set(db.scalars(select(RuleUsageDay.rule_id).distinct()))
    names = {f.external_id or "": f.hostname for f, _, _ in where.members}
    reached: dict[tuple[Any, ...], tuple[str, ...]] = {}
    rows = db.execute(
        select(
            r, cast(r.source_ranges, Text), cast(r.destination_ranges, Text), cast(r.port_ranges, Text)
        ).where(r.removed_at.is_(None))
    ).unique()  # fmt: skip
    for rule, source, destination, ports in rows:
        key = (rule.scope_id, tuple(rule.targets), rule.target_negate)
        if key not in reached:
            reached[key] = tuple(f.external_id or "" for f in where.firewalls(rule))
        serials = reached[key]
        extra = rule.provider_attributes
        conditions = tuple(
            (name, repr(value)) for name in _CONDITIONS if (value := extra.get(name)) and value not in ("any", ["any"])
        )
        counters = tuple(
            HitCounter(
                names.get(s, s), h.get("count"), _time(h.get("last")), _time(h.get("since")), _time(h.get("read"))
            )
            for s, h in rule.hits.items()
            if s in serials
        )
        facts = RuleFacts(
            id=rule.id, name=rule.name, kind=rule.kind, scope=rule.scope.name,
            chain=tuple(where.chain(rule.scope_id)) or (rule.scope_id,), order=rule.sort_key, rule_type=rule.rule_type,
            source_zones=frozenset(rule.source_zones), destination_zones=frozenset(rule.destination_zones),
            sources=tuple(rule.sources), destinations=tuple(rule.destinations),
            source_text=partial(ranges_from_text, source), destination_text=partial(ranges_from_text, destination),
            port_text=partial(ranges_from_text, ports),
            negated=rule.negate_source or rule.negate_destination,
            unresolved_addresses=tuple(rule.unresolved_addresses), unresolved_services=tuple(rule.unresolved_services),
            applications=frozenset(rule.applications), services=frozenset(rule.services), action=rule.action,
            enabled=rule.enabled, security_profile=rule.security_profile, description=rule.description,
            tags=tuple(rule.tags), owner=rule.owner, application_name=rule.application_name,
            business_justification=rule.business_justification, expires_on=rule.expires_on,
            first_seen_at=rule.first_seen_at, targets=frozenset(rule.targets),
            firewalls=tuple(names.get(s, s) for s in serials), counters=counters,
            logs_traffic=rule.kind == "nat" or extra.get("log-end") == "yes" or extra.get("log-start") == "yes",
            conditions=conditions, seen_in_use=rule.id in used,
        )  # fmt: skip
        yield facts, _digest(rule, conditions)


def _time(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _digest(rule: PolicyRule, conditions: Any) -> str:
    """Changes when the rule matches other traffic or acts differently. A renamed rule stays the same."""
    parts = (
        rule.kind, rule.source_zones, rule.destination_zones, rule.ranges_digest, rule.unresolved_addresses,
        rule.applications, rule.services, rule.action, rule.enabled, rule.targets, rule.target_negate, conditions,
        rule.security_profile,
    )  # fmt: skip
    return hashlib.sha256(repr(parts).encode()).hexdigest()


def _words(value: str) -> tuple[str, ...]:
    return tuple(w.strip() for w in value.split(",") if w.strip())


# -- the assessment


def is_due(db: Session) -> bool:
    """After anything that can change a result, and once on each new day, because dates pass."""
    last = db.scalar(select(func.max(AssessmentRun.started_at)))
    if last is None:
        return db.scalar(select(PolicyRule.id).limit(1)) is not None
    now = utcnow()
    if now - last < _NOT_MORE_OFTEN_THAN:
        return False
    if last.date() < now.date():
        return True
    newest = db.execute(
        select(
            select(func.max(Integration.last_synced_at)).scalar_subquery(),
            select(func.max(RuleEvent.at)).scalar_subquery(),
            select(func.max(CheckSetting.updated_at)).scalar_subquery(),
            select(func.max(SystemSetting.updated_at))
            .where(SystemSetting.key.startswith("assessment."))
            .scalar_subquery(),
        )
    ).one()
    return any(t is not None and t > last for t in newest)


def run(db: Session) -> dict[str, Any]:
    started = utcnow()
    where = Where.load(db)
    loaded = list(load_facts(db, where))
    context = Context(
        now=started,
        internet_zones=frozenset(z.lower() for z in _words(settings.get_value(db, "assessment.internet_zones"))),
        ticket_prefixes=tuple(p.upper() for p in _words(settings.get_value(db, "assessment.ticket_prefixes"))),
        rules=[facts for facts, _ in loaded],
    )
    checks = configured(db)
    found: dict[tuple[uuid.UUID, str], tuple[Detection, str]] = {}
    undecided: set[tuple[uuid.UUID, str]] = set()
    failed: set[str] = set()
    for c in checks:
        if not c.enabled:
            continue
        try:
            for facts, digest in loaded:
                answer = c.check.run(facts, context, c.params)
                if isinstance(answer, Detection):
                    found[(facts.id, c.check.code)] = (answer, digest)
                elif answer is not None:
                    undecided.add((facts.id, c.check.code))
        except Exception as exc:
            # One broken check must not stop the others, and must not make its findings look fixed.
            log.exception("check_failed", check=c.check.code, error=type(exc).__name__)
            failed.add(c.check.code)
            found = {k: v for k, v in found.items() if k[1] != c.check.code}
    states = {facts.id: usage(facts, started) for facts, _ in loaded}
    counts = _store(db, checks, found, undecided, failed, {facts.id for facts, _ in loaded}, started)
    _store_usage(db, {f.id: f for f, _ in loaded}, states, started)
    db.flush()
    metrics = _metrics(db, [f for f, _ in loaded], states, started)
    db.add(AssessmentRun(id=uuid.uuid4(), started_at=started, finished_at=utcnow(), metrics=metrics))
    db.commit()
    outcome: dict[str, Any] = {"rules": len(loaded)} | {
        k: counts[k] for k in ("new", "returned", "fixed", "still_there")
    }
    if failed:
        outcome |= {"_failed": True, "reason": f"These checks failed: {', '.join(sorted(failed))}. The others ran."}
    return outcome


def add_event(
    db: Session, finding: Finding, kind: str, *, at: datetime | None = None, actor: str | None = None,
    comment: str = "", **details: Any,
) -> None:  # fmt: skip
    db.add(
        FindingEvent(
            id=uuid.uuid4(), finding_id=finding.id, at=at or utcnow(), kind=kind, actor=actor, comment=comment,
            details=details,
        )
    )  # fmt: skip


def _store(
    db: Session,
    checks: list[Configured],
    found: dict[tuple[uuid.UUID, str], tuple[Detection, str]],
    undecided: set[tuple[uuid.UUID, str]],
    failed: set[str],
    current_rules: set[uuid.UUID],
    now: datetime,
) -> Counter[str]:
    by_code = {c.check.code: c for c in checks}
    count: Counter[str] = Counter()
    # Locked until the commit, so nobody's edit is overwritten by the assessment.
    known = {
        (f.rule_id, f.check_code): f
        for f in db.scalars(select(Finding).with_for_update(of=Finding).execution_options(populate_existing=True))
    }
    serious: list[uuid.UUID] = []  # their rules
    numbers = iter(_next_numbers(db, len(found.keys() - known.keys())))
    for key, (detection, digest) in found.items():
        severity = by_code[key[1]].severity
        f = known.get(key)
        if f is None:
            number = next(numbers)
            f = Finding(
                id=uuid.uuid4(), number=number, rule_id=key[0], check_code=key[1], severity=severity,
                sort_key=_sort_key(severity, number), reason=detection.reason,
                evidence=[list(e) for e in detection.evidence], rule_digest=digest, status="open", detected=True,
                first_detected_at=now, last_detected_at=now, occurrences=1, revision=1,
            )  # fmt: skip
            db.add(f)
            add_event(db, f, "detected", at=now, severity=severity, reason=detection.reason)
            count["new"] += 1
            if severity == "critical":
                serious.append(key[0])
            continue
        _refresh(db, f, detection, digest, severity, now, count)
    for key, f in known.items():
        if key in found or key in undecided or f.check_code in failed or not f.detected:
            continue
        c = by_code.get(f.check_code)
        if f.rule_id not in current_rules:
            why = "The rule was removed."
        elif c is None or not c.enabled:
            why = "The check was switched off."
        else:
            why = "The rule no longer has this problem."
        f.detected = False
        if f.status != "closed":
            f.status = "fixed"
        f.revision += 1
        add_event(db, f, "fixed", at=now, reason=why)
        count["fixed"] += 1
    places = list(db.scalars(select(PolicyRule.scope_id).where(PolicyRule.id.in_(serious)))) if serious else []
    for user in identity.users_with_permission(db, "finding:manage") if serious else []:
        own = access.own_scopes(db, user)
        mine = sum(own is None or p in own for p in places)
        if not mine:
            continue
        notifications.notify(
            db, [user.id], title=f"{mine} new critical {'finding' if mine == 1 else 'findings'}",
            body="The latest assessment of the firewall rules found them.", severity="critical",
            link="/rule-analysis/findings?severity=critical",
        )  # fmt: skip
    return count


def _refresh(
    db: Session, f: Finding, detection: Detection, digest: str, severity: str, now: datetime, count: Counter[str]
) -> None:
    changed = f.rule_digest != digest
    if not f.detected:
        f.detected, f.occurrences = True, f.occurrences + 1
        # An exception that is still valid covers the same rule again, but not a rule that changed meanwhile.
        covered = f.exception_approved_by and f.exception_until and f.exception_until >= now.date() and not changed
        f.status = "accepted" if covered else "open"
        f.revision += 1
        add_event(db, f, "returned", at=now, reason=detection.reason)
        count["returned"] += 1
    else:
        count["still_there"] += 1
        if f.status == "accepted" and f.exception_until and f.exception_until < now.date():
            f.status, f.revision = "open", f.revision + 1
            add_event(db, f, "exception_ended", at=now, reason=f"The exception ended on {f.exception_until}.")
        elif f.status in ("accepted", "exception_requested") and changed:
            f.status, f.revision = "open", f.revision + 1
            add_event(db, f, "exception_ended", at=now, reason="The rule changed after the exception was written.")
    if severity != f.severity:
        add_event(db, f, "severity", at=now, before=f.severity, after=severity)
        f.severity, f.sort_key = severity, _sort_key(severity, f.number)
    if detection.reason != f.reason:
        add_event(db, f, "changed", at=now, before=f.reason, after=detection.reason)
        f.reason = detection.reason
    evidence = [list(e) for e in detection.evidence]
    if evidence != f.evidence:
        f.evidence = evidence
    f.rule_digest, f.last_detected_at = digest, now


def _sort_key(severity: str, number: int) -> str:
    return f"{SEVERITIES.index(severity)}{number:012}"  # type: ignore[arg-type]


def _next_numbers(db: Session, amount: int) -> Sequence[int]:
    if not amount:
        return []
    return db.scalars(select(func.nextval("finding_number")).select_from(func.generate_series(1, amount))).all()


def _store_usage(db: Session, rules: dict[Any, RuleFacts], states: dict[Any, Usage], now: datetime) -> None:
    db.execute(delete(RuleUsageState))
    rows = [
        {
            "rule_id": rule_id, "state": u.state, "last_hit_at": u.last_hit_at, "idle_since": u.idle_since,
            "counting_since": u.counting_since, "complete": u.complete, "missing": list(u.missing),
            "logs_traffic": rules[rule_id].logs_traffic, "assessed_at": now,
        }
        for rule_id, u in states.items()
    ]  # fmt: skip
    if rows:
        db.execute(insert(RuleUsageState), rows)


def _metrics(db: Session, rules: list[RuleFacts], states: dict[Any, Usage], now: datetime) -> dict[str, Any]:
    active = Finding.status.in_(ACTIVE)
    by_severity = dict(
        db.execute(select(Finding.severity, func.count()).where(active).group_by(Finding.severity)).all()
    )
    by_check = dict(
        db.execute(select(Finding.check_code, func.count()).where(active).group_by(Finding.check_code)).all()
    )
    enabled = [r for r in rules if r.enabled]
    return {
        "rules": len(rules),
        "severity": {s: by_severity.get(s, 0) for s in SEVERITIES},
        "check": by_check,
        "accepted": db.scalar(select(func.count()).where(Finding.status == "accepted")),
        "unused": {str(d): sum(states[r.id].unused_for(d, now) for r in enabled) for d in WINDOWS},
    }


# -- queries


@dataclass(frozen=True)
class FindingFilter:
    q: str | None = None
    severity: str | None = None
    status: str | None = None  # one status, "active", or None for all
    check: str | None = None
    category: str | None = None
    rule: uuid.UUID | None = None
    firewall: uuid.UUID | None = None
    environment: str | None = None
    assignee: str | None = None  # "me", "none" or a user id


def _filtered(db: Session, f: FindingFilter, me: uuid.UUID) -> Select[Any]:
    x = Finding
    stmt = select(x).join(PolicyRule, PolicyRule.id == x.rule_id)
    if f.q:
        number = re.fullmatch(r"fnd-?0*(\d{1,9})", f.q.strip().lower())
        words = (PolicyRule.name, PolicyRule.uuid, PolicyRule.owner, x.reason, x.ticket)
        match = or_(*(c.icontains(f.q, autoescape=True) for c in words))
        stmt = stmt.where(or_(match, x.number == int(number[1])) if number else match)
    if f.severity:
        stmt = stmt.where(x.severity == f.severity)
    if f.status:
        stmt = stmt.where(x.status.in_(ACTIVE) if f.status == "active" else x.status == f.status)
    if f.check:
        stmt = stmt.where(x.check_code == f.check)
    if f.category:
        stmt = stmt.where(x.check_code.in_([c.code for c in CHECKS.values() if c.category == f.category]))
    if f.rule:
        stmt = stmt.where(x.rule_id == f.rule)
    if f.firewall or f.environment:
        stmt = stmt.where(policies.reaches(db, firewall=f.firewall, environment=f.environment))
    if f.assignee == "none":
        stmt = stmt.where(x.assignee_id.is_(None))
    elif f.assignee == "me":
        stmt = stmt.where(x.assignee_id == me)
    elif f.assignee:
        stmt = stmt.where(x.assignee_id == uuid.UUID(f.assignee))
    return stmt


def list_findings(db: Session, params: PageParams, f: FindingFilter, me: uuid.UUID) -> Any:
    return paginate(db, _filtered(db, f, me), params, Finding.sort_key, Finding.id, ascending=True)


def count_findings(db: Session, f: FindingFilter, me: uuid.UUID) -> int:
    return db.scalar(select(func.count()).select_from(_filtered(db, f, me).subquery())) or 0


def export_findings(db: Session, f: FindingFilter, me: uuid.UUID) -> list[Finding]:
    return list(db.scalars(_filtered(db, f, me).order_by(Finding.sort_key)).unique())


def get_finding(db: Session, finding_id: uuid.UUID, *, lock: bool = False) -> Finding:
    stmt = select(Finding).where(Finding.id == finding_id)
    row = db.scalar(stmt.with_for_update(of=Finding).execution_options(populate_existing=True) if lock else stmt)
    if row is None:
        raise NotFound("This finding does not exist.")
    return row


def history(db: Session, finding_id: uuid.UUID, params: PageParams) -> Any:
    get_finding(db, finding_id)
    stmt = select(FindingEvent).where(FindingEvent.finding_id == finding_id)
    return paginate(db, stmt, params, FindingEvent.at, FindingEvent.id)


def last_run(db: Session) -> AssessmentRun | None:
    return db.scalar(select(AssessmentRun).order_by(AssessmentRun.started_at.desc()).limit(1))


def trend(db: Session, days: int) -> list[tuple[date, dict[str, Any]]]:
    """The last assessment of each day."""
    since = utcnow() - timedelta(days=days)
    rows = db.scalars(select(AssessmentRun).where(AssessmentRun.started_at >= since).order_by(AssessmentRun.started_at))
    return list({r.started_at.date(): r.metrics for r in rows}.items())


@dataclass(frozen=True)
class Overview:
    severity: dict[str, int]
    check: dict[str, int]
    status: dict[str, int]
    firewalls: list[dict[str, Any]]
    environments: list[dict[str, Any]]


def overview(db: Session) -> Overview:
    """Counted now, not taken from the last run: somebody may have worked on findings since."""
    x = Finding
    active = x.status.in_(ACTIVE)
    status = dict(db.execute(select(x.status, func.count()).group_by(x.status)).all())
    severity = dict(db.execute(select(x.severity, func.count()).where(active).group_by(x.severity)).all())
    check = dict(db.execute(select(x.check_code, func.count()).where(active).group_by(x.check_code)).all())
    r = PolicyRule
    groups = db.execute(
        select(r.scope_id, r.targets, r.target_negate, x.severity, func.count())
        .join(r, r.id == x.rule_id)
        .where(active)
        .group_by(r.scope_id, r.targets, r.target_negate, x.severity)
    )
    where = Where.load(db)
    totals: dict[uuid.UUID, Counter[str]] = {m[0].id: Counter() for m in where.members}
    places: dict[str | None, Counter[str]] = {}
    for scope_id, targets, negate, sev, n in groups:
        reached = where.reached(scope_id, targets, negate)
        for firewall in reached:
            totals[firewall.id][sev] += n
        # A rule on ten firewalls of one environment is one finding there, not ten.
        for environment in {f.environment for f in reached}:
            places.setdefault(environment, Counter())[sev] += n
    named = {m[0].id: m[0] for m in where.members}

    def worst(item: dict[str, Any]) -> tuple[int, ...]:
        return tuple(-item["severity"][s] for s in SEVERITIES)

    firewalls = [
        {"id": i, "hostname": named[i].hostname, "environment": named[i].environment, "severity": _full(c)}
        for i, c in totals.items()
    ]
    environments = [{"environment": e, "severity": _full(c)} for e, c in places.items()]
    return Overview(
        _full(severity), check, status,
        sorted(firewalls, key=lambda i: (worst(i), i["hostname"])), sorted(environments, key=worst),
    )  # fmt: skip


def _full(counts: Any) -> dict[str, int]:
    return {s: counts.get(s, 0) for s in SEVERITIES}


# -- usage


def _window(days: int) -> dict[str, Any]:
    u, cutoff = RuleUsageState, utcnow() - timedelta(days=days)
    used = and_(u.last_hit_at.is_not(None), u.last_hit_at > cutoff)
    unused = and_(u.complete, u.idle_since.is_not(None), u.idle_since <= cutoff)
    return {"used": used, "unused": unused, "unknown": and_(~func.coalesce(used, False), ~func.coalesce(unused, False))}


def rule_count(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(PolicyRule).where(PolicyRule.removed_at.is_(None))) or 0


def usage_summary(db: Session) -> dict[str, Any]:
    u = RuleUsageState
    r = PolicyRule
    base = select(func.count()).select_from(u).join(r, r.id == u.rule_id).where(r.enabled, r.removed_at.is_(None))
    columns = [
        base.with_only_columns(*(func.count().filter(c) for c in _window(d).values())) for d in WINDOWS
    ]  # fmt: skip
    windows = [
        dict(zip(("used", "unused", "unknown"), db.execute(c).one(), strict=True)) | {"days": d}
        for d, c in zip(WINDOWS, columns, strict=True)
    ]
    states = dict(
        db.execute(
            select(u.state, func.count())
            .join(r, r.id == u.rule_id)
            .where(r.enabled, r.removed_at.is_(None))
            .group_by(u.state)
        ).all()
    )  # fmt: skip
    return {"windows": windows, "states": states}


def list_usage(
    db: Session, params: PageParams, f: RuleFilter, *, days: int, result: str | None, state: str | None
) -> tuple[list[tuple[PolicyRule, RuleUsageState]], str | None]:
    u = RuleUsageState
    stmt = policies.filtered(db, f).join(u, u.rule_id == PolicyRule.id).where(PolicyRule.enabled)
    if result:
        stmt = stmt.where(_window(days)[result])
    if state:
        stmt = stmt.where(u.state == state)
    rows, cursor = paginate(db, stmt, params, PolicyRule.sort_key, PolicyRule.id, ascending=True)
    states = {s.rule_id: s for s in db.scalars(select(u).where(u.rule_id.in_([r.id for r in rows])))}
    return [(r, states[r.id]) for r in rows], cursor


def usage_of(db: Session, rule_id: uuid.UUID) -> RuleUsageState | None:
    return db.scalar(select(RuleUsageState).where(RuleUsageState.rule_id == rule_id))


def utilisation(db: Session, days: int) -> list[tuple[date, int, int]]:
    """For each day: the hits that all rules gained, and how many rules gained any."""
    x = RuleUsageDay
    rows = db.execute(
        select(x.day, func.sum(x.gained), func.count())
        .where(x.day > utcnow().date() - timedelta(days=days))
        .group_by(x.day)
        .order_by(x.day)
    )
    return [(day, int(hits), rules) for day, hits, rules in rows]
