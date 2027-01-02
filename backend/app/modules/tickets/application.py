"""Requested items from ServiceNow: bring in, keep up to date, pause, and write work notes back."""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import structlog
from sqlalchemy import Select, exists, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.concurrency import check_version
from app.core.config import get_settings
from app.core.db import utcnow
from app.core.errors import Conflict, NotFound, Unprocessable
from app.core.pagination import PageParams, paginate
from app.core.vault import VaultError
from app.modules.changes.infrastructure import ChangeRequest
from app.modules.identity import application as identity
from app.modules.identity.domain import Principal
from app.modules.integrations import application as integrations
from app.modules.integrations.infrastructure import Integration
from app.modules.notifications import application as notifications
from app.modules.policies.infrastructure import PolicyRule
from app.modules.tickets.domain import (
    BY_CODE,
    DEFAULT_MAP,
    FIELDS,
    FINISHED,
    IN_RULES,
    MAX_NUMBERS,
    NOT_PAUSABLE,
    SIMULATED_MAP,
    VALIDATED,
    Parsed,
    check_map,
    check_rule_map,
    parse,
    read_numbers,
)
from app.modules.tickets.infrastructure import (
    Ticket,
    TicketComment,
    TicketEvent,
    TicketFieldMap,
    TicketRule,
    open_servicenow,
)
from app.modules.tickets.rules import (
    MAX_RULES,
    ParsedRule,
    Relation,
    Traffic,
    digest,
    looks_like_rules,
    match_rows,
    parse_rule,
    relations,
)
from connectors.contracts import AccessDenied, ConnectorError
from connectors.servicenow.client import BATCH, ROW_BATCH, Record, Row, ServiceNow

log = structlog.get_logger(__name__)
SERVICENOW = "servicenow"
MAX_ATTEMPTS = 5


def _event(db: Session, ticket_id: uuid.UUID, kind: str, direction: str, **more: Any) -> None:
    db.add(TicketEvent(id=uuid.uuid4(), ticket_id=ticket_id, kind=kind, direction=direction, **more))


# -- bring in


@dataclass(frozen=True)
class Imported:
    integration_id: uuid.UUID
    added: list[str]
    known: list[str]
    invalid: list[str]
    repeated: list[str]


def connections(db: Session) -> list[Integration]:
    return [i for i in integrations.list_all(db) if i.type == SERVICENOW and i.status != "disabled"]


def _connection(db: Session, integration_id: uuid.UUID | None) -> Integration:
    ready = connections(db)
    if integration_id:
        ready = [i for i in ready if i.id == integration_id]
    if not ready:
        raise Conflict("No ServiceNow is connected. Add one under Integrations.", code="no_servicenow")
    if len(ready) > 1:
        raise Unprocessable("More than one ServiceNow is connected. Choose one.")
    integrations.check_can_connect(ready[0])
    return ready[0]


def add(
    db: Session, principal: Principal, texts: Sequence[str], *, integration_id: uuid.UUID | None, file_name: str = ""
) -> Imported:
    """Registers the numbers. A background job reads the details."""
    numbers = read_numbers(texts)
    if not numbers.valid:
        raise Unprocessable("There is no ticket number in this. A number looks like RITM0012345.")
    if len(numbers.valid) > MAX_NUMBERS:
        raise Unprocessable(f"Import at most {MAX_NUMBERS} tickets at a time.")
    where = _connection(db, integration_id)
    # A moment apart, so that the list keeps the order of the file: the first number on top.
    now = utcnow()
    # ON CONFLICT, because two people may bring in the same ticket at the same moment.
    made = dict(
        db.execute(
            insert(Ticket)
            .values(
                [
                    {
                        "id": uuid.uuid4(), "integration_id": where.id, "number": n, "status": "imported",
                        "data_origin": where.data_origin, "added_by_id": principal.user_id, "fetch_state": "waiting",
                        "created_at": now - timedelta(microseconds=i),
                    }
                    for i, n in enumerate(numbers.valid)
                ]
            )
            .on_conflict_do_nothing(index_elements=["integration_id", "number"])
            .returning(Ticket.number, Ticket.id)
        ).all()
    )  # fmt: skip
    detail = f"From the file {file_name}" if file_name else ""
    for id_ in made.values():
        _event(db, id_, "imported", "hub", actor=principal.display_name, detail=detail)
    added = [n for n in numbers.valid if n in made]
    identity.record(
        db, principal, "ticket.import", resource_type="ticket",
        details={"added": added, "known": len(numbers.valid) - len(added), "file": file_name or None,
                 "servicenow": where.name},
    )  # fmt: skip
    db.commit()
    return Imported(
        where.id, added, [n for n in numbers.valid if n not in made], list(numbers.invalid), list(numbers.repeated)
    )


# -- read


@dataclass(frozen=True)
class TicketFilter:
    q: str = ""
    status: str = ""
    environment: str = ""
    integration_id: uuid.UUID | None = None
    attention: bool = False
    mine: bool = False


def _filtered(principal: Principal, f: TicketFilter) -> Select[Any]:
    stmt = select(Ticket)
    if f.q:
        words = (
            Ticket.number, Ticket.request_number, Ticket.application, Ticket.requested_by, Ticket.short_description,
            func.array_to_string(Ticket.sources, " "), func.array_to_string(Ticket.destinations, " "),
        )  # fmt: skip
        in_rules = (
            TicketRule.source_system_name, TicketRule.destination_system_name, TicketRule.source_system,
            TicketRule.destination_system, *(func.array_to_string(c, " ") for c in
            (TicketRule.sources, TicketRule.destinations, TicketRule.fqdns, TicketRule.services)),
        )  # fmt: skip
        rule = exists().where(
            TicketRule.ticket_id == Ticket.id, TicketRule.removed_at.is_(None),
            or_(*(w.icontains(f.q, autoescape=True) for w in in_rules)),
        )  # fmt: skip
        stmt = stmt.where(or_(rule, *(w.icontains(f.q, autoescape=True) for w in words)))
    if f.status:
        stmt = stmt.where(Ticket.status == f.status)
    if f.environment:
        stmt = stmt.where(Ticket.environment == f.environment)
    if f.integration_id:
        stmt = stmt.where(Ticket.integration_id == f.integration_id)
    if f.attention:
        stmt = stmt.where(_needs_attention())
    if f.mine:
        stmt = stmt.where(Ticket.added_by_id == principal.user_id)
    return stmt


def _needs_attention() -> Any:
    return or_(
        Ticket.fetch_state.in_(("not_found", "failed")),
        func.cardinality(Ticket.missing) > 0,
        func.cardinality(Ticket.problems) > 0,
        Ticket.rule_trouble > 0,
    )


def list_tickets(db: Session, principal: Principal, params: PageParams, f: TicketFilter) -> Any:
    return paginate(db, _filtered(principal, f), params, Ticket.created_at, Ticket.id)


def for_export(db: Session, principal: Principal, f: TicketFilter) -> tuple[int, Any]:
    stmt = _filtered(principal, f)
    total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0
    return total, stmt.order_by(Ticket.number)


def summary(db: Session) -> dict[str, Any]:
    by_status = dict(db.execute(select(Ticket.status, func.count(Ticket.id)).group_by(Ticket.status)).all())
    return {
        "total": sum(by_status.values()),
        "by_status": by_status,
        "waiting": db.scalar(select(func.count(Ticket.id)).where(Ticket.fetch_state == "waiting")) or 0,
        "rules": db.scalar(select(func.coalesce(func.sum(Ticket.rule_count), 0))) or 0,
        "rule_trouble": db.scalar(select(func.coalesce(func.sum(Ticket.rule_trouble), 0))) or 0,
        "by_validation": dict(
            db.execute(
                select(TicketRule.validation_status, func.count(TicketRule.id))
                .where(TicketRule.removed_at.is_(None), TicketRule.validation_status.is_not(None))
                .group_by(TicketRule.validation_status)
            ).all()
        ),
        "attention": db.scalar(select(func.count(Ticket.id)).where(_needs_attention())) or 0,
    }


def get(db: Session, ticket_id: uuid.UUID, *, lock: bool = False) -> Ticket:
    stmt = select(Ticket).where(Ticket.id == ticket_id)
    row = db.scalar(stmt.with_for_update(of=Ticket) if lock else stmt)
    if row is None:
        raise NotFound("This ticket does not exist.")
    return row


def events(db: Session, ticket: Ticket) -> list[TicketEvent]:
    stmt = select(TicketEvent).where(TicketEvent.ticket_id == ticket.id)
    return list(db.scalars(stmt.order_by(TicketEvent.at.desc(), TicketEvent.id).limit(200)))


@dataclass(frozen=True)
class RuleView:
    rule: TicketRule
    related: list[tuple[int, Relation]]  # rules of the same ticket, by number
    elsewhere: list[str]  # other open tickets that ask for exactly the same


def rules(db: Session, ticket: Ticket) -> list[RuleView]:
    """The rules that are in the ticket now. At most a hundred, so they come in one piece."""
    stmt = select(TicketRule).where(TicketRule.ticket_id == ticket.id, TicketRule.removed_at.is_(None))
    found = list(db.scalars(stmt.order_by(TicketRule.number)))
    clear = [r for r in found if r.entry == "complete"]
    related = relations([Traffic(r.number, r.sources, r.destinations, r.fqdns, r.services) for r in clear])
    same: dict[str, set[str]] = {}
    others = db.execute(
        select(TicketRule.fingerprint, Ticket.number)
        .join(Ticket, Ticket.id == TicketRule.ticket_id)
        .where(
            TicketRule.fingerprint.in_({r.fingerprint for r in clear}), TicketRule.removed_at.is_(None),
            Ticket.id != ticket.id, Ticket.data_origin == ticket.data_origin, Ticket.status.not_in(FINISHED),
        )
    )  # fmt: skip
    for mark, number in others:
        same.setdefault(mark or "", set()).add(number)
    return [
        RuleView(r, related.get(r.number, []), sorted(same.get(r.fingerprint or "", ())))  # type: ignore[arg-type]
        for r in found
    ]


def comments(db: Session, ticket: Ticket) -> list[TicketComment]:
    stmt = select(TicketComment).where(TicketComment.ticket_id == ticket.id)
    return list(db.scalars(stmt.order_by(TicketComment.created_at.desc(), TicketComment.id)))


def linked_rules(db: Session, ticket: Ticket) -> list[PolicyRule]:
    """Rules on the firewalls that carry this number in their name, description or tags."""
    stmt = select(PolicyRule).where(
        PolicyRule.data_origin == ticket.data_origin,
        PolicyRule.removed_at.is_(None),
        or_(
            PolicyRule.name.icontains(ticket.number),
            PolicyRule.description.icontains(ticket.number),
            func.array_to_string(PolicyRule.tags, " ").icontains(ticket.number),
        ),
    )
    return list(db.scalars(stmt.order_by(PolicyRule.name).limit(50)).unique())


def linked_changes(db: Session, ticket: Ticket) -> list[ChangeRequest]:
    """Change requests in the Hub that name this ticket. Dummy tickets and real changes never meet."""
    stmt = select(ChangeRequest).where(
        ChangeRequest.data_origin == ticket.data_origin, ChangeRequest.business_justification.icontains(ticket.number)
    )
    return list(db.scalars(stmt.order_by(ChangeRequest.created_at.desc()).limit(50)).unique())


# -- work on one ticket


def refresh(db: Session, principal: Principal, ticket_id: uuid.UUID) -> Ticket:
    row = get(db, ticket_id, lock=True)
    integrations.check_can_connect(row.integration)
    row.fetch_state, row.fetch_attempts, row.fetch_error = "waiting", 0, None
    identity.record(
        db, principal, "ticket.refresh", resource_type="ticket", resource_id=row.id, details={"ticket": row.number}
    )
    db.commit()
    return row


def hold(db: Session, principal: Principal, ticket_id: uuid.UUID, expected: int, reason: str) -> Ticket:
    row = get(db, ticket_id, lock=True)
    check_version(row.revision, expected)
    if row.status in NOT_PAUSABLE:
        raise Conflict("This ticket cannot be put on hold now.", code="wrong_status")
    row.status_before_hold, row.status, row.hold_reason = row.status, "on_hold", reason
    return _moved(db, principal, row, "hold", reason)


def resume(db: Session, principal: Principal, ticket_id: uuid.UUID, expected: int) -> Ticket:
    row = get(db, ticket_id, lock=True)
    check_version(row.revision, expected)
    if row.status != "on_hold" or row.status_before_hold is None:
        raise Conflict("This ticket is not on hold.", code="wrong_status")
    before = row.status_before_hold
    # The details may have arrived in the meantime.
    row.status = "pending_validation" if before == "imported" and row.first_read_at else before
    row.status_before_hold, row.hold_reason = None, ""
    return _moved(db, principal, row, "resume", "")


def _moved(db: Session, principal: Principal, row: Ticket, what: str, detail: str) -> Ticket:
    row.revision += 1
    _event(db, row.id, what, "hub", actor=principal.display_name, detail=detail)
    identity.record(
        db, principal, f"ticket.{what}", resource_type="ticket", resource_id=row.id,
        details={"ticket": row.number, "reason": detail},
    )  # fmt: skip
    db.commit()
    db.refresh(row)
    return row


def remove(db: Session, principal: Principal, ticket_id: uuid.UUID) -> None:
    """Only a number that ServiceNow never answered for, such as a typing error."""
    row = get(db, ticket_id, lock=True)
    if row.first_read_at is not None:
        raise Conflict("The Hub keeps every ticket it has read. Put it on hold instead.", code="keeps_history")
    identity.record(
        db, principal, "ticket.remove", resource_type="ticket", resource_id=row.id, details={"ticket": row.number}
    )
    db.delete(row)
    db.commit()


# -- work notes


def comment(db: Session, principal: Principal, ticket_id: uuid.UUID, text: str) -> TicketComment:
    row = get(db, ticket_id)
    if row.sys_id is None:
        raise Conflict("The Hub has not found this ticket in ServiceNow yet.", code="not_read")
    where = row.integration
    if where.status == "disabled":
        raise Conflict("This ServiceNow is disabled.", code="integration_disabled")
    if where.data_origin == "live" and not where.credential("write"):
        raise Conflict(
            "This ServiceNow is connected for reading only. An administrator can add an account for work notes.",
            code="read_only",
        )
    made = TicketComment(id=uuid.uuid4(), ticket_id=row.id, author_id=principal.user_id, body=text, state="waiting")
    db.add(made)
    identity.record(
        db, principal, "ticket.comment", resource_type="ticket", resource_id=row.id,
        details={"ticket": row.number, "comment_id": str(made.id), "servicenow": where.name},
    )  # fmt: skip
    db.commit()
    return made


def retry_comment(db: Session, principal: Principal, ticket_id: uuid.UUID, comment_id: uuid.UUID) -> TicketComment:
    row = get(db, ticket_id)
    note = db.scalar(
        select(TicketComment)
        .where(TicketComment.id == comment_id, TicketComment.ticket_id == row.id)
        .with_for_update(of=TicketComment)
    )
    if note is None:
        raise NotFound("This work note does not exist.")
    if note.state != "failed":
        raise Conflict("Only a work note that failed can be sent again.", code="wrong_status")
    # The count stays above zero, so the Hub first looks whether the note arrived after all.
    note.state, note.error, note.attempts = "waiting", None, 1
    identity.record(
        db, principal, "ticket.comment_retry", resource_type="ticket", resource_id=row.id,
        details={"ticket": row.number, "comment_id": str(note.id)},
    )  # fmt: skip
    db.commit()
    return note


# -- where the fields are


Maps = tuple[Integration, dict[str, str], dict[str, str], int]


def field_map(db: Session, integration_id: uuid.UUID) -> Maps:
    where = integrations.get(db, integration_id)
    if where.type != SERVICENOW:
        raise NotFound("This integration is not a ServiceNow.")
    row = db.get(TicketFieldMap, integration_id)
    if row:
        # A field added by a newer version of the Hub starts without a source.
        return where, {code: row.fields.get(code, "") for code in BY_CODE}, check_rule_map(row.rules), row.revision
    return where, dict(SIMULATED_MAP if where.data_origin == "simulated" else DEFAULT_MAP), check_rule_map({}), 0


def save_field_map(
    db: Session, principal: Principal, integration_id: uuid.UUID, expected: int, given: dict[str, str],
    given_rules: dict[str, str] | None,
) -> Maps:  # fmt: skip
    where, before, before_rules, revision = field_map(db, integration_id)
    check_version(revision, expected)
    try:
        fields, rules = check_map(given), check_rule_map(before_rules if given_rules is None else given_rules)
    except ValueError as exc:
        raise Unprocessable(f"{exc}.") from exc
    row = db.get(TicketFieldMap, integration_id, with_for_update=True)
    if row is None:
        done = db.execute(
            insert(TicketFieldMap)
            .values(integration_id=integration_id, fields=fields, rules=rules, revision=1)
            .on_conflict_do_nothing()
            .returning(TicketFieldMap.integration_id)
        ).first()
        if done is None:
            raise Conflict("Someone else just saved this. Reload the page.", code="version_conflict")
    else:
        check_version(row.revision, expected)
        row.fields, row.rules, row.revision = fields, rules, row.revision + 1
    changed = {k: {"before": before[k], "after": v} for k, v in fields.items() if before[k] != v}
    changed |= {f"rule.{k}": {"before": before_rules[k], "after": v} for k, v in rules.items() if before_rules[k] != v}
    identity.record(
        db, principal, "ticket.fields", resource_type="integration", resource_id=integration_id,
        details={"servicenow": where.name, "changes": changed},
    )  # fmt: skip
    db.commit()
    return field_map(db, integration_id)


# -- the worker's part


def test_connection(db: Session, integration_id: uuid.UUID) -> dict[str, Any]:
    row = integrations.get(db, integration_id)
    db.commit()
    with open_servicenow(get_settings(), row) as snow:
        detail = snow.check()
    integrations.set_outcome(db, integration_id, error=None, detail=detail)
    return {"system": detail}


def sync(db: Session, integration_id: uuid.UUID) -> dict[str, Any]:
    """Every ticket that is not finished is read again."""
    db.execute(
        update(Ticket)
        .where(Ticket.integration_id == integration_id, Ticket.status.not_in(FINISHED))
        .values(fetch_state="waiting", fetch_attempts=0)
        .execution_options(synchronize_session=False)
    )
    db.commit()
    found = fetch(db, integration_id)
    if not found["tickets"] + found["not_found"]:
        detail = test_connection(db, integration_id)["system"]
        integrations.set_outcome(db, integration_id, error=None, detail=detail, synced=True)
    return found


def fetch(db: Session, integration_id: uuid.UUID) -> dict[str, Any]:
    """Reads the tickets that wait for it, in groups. One group is one transaction."""
    where, sources, rule_map, _ = field_map(db, integration_id)
    found = {"tickets": 0, "changed": 0, "not_found": 0, "rules": 0}
    waiting = select(Ticket.id, Ticket.number).where(
        Ticket.integration_id == integration_id, Ticket.fetch_state == "waiting"
    )
    # Works through what it saw first. What is added meanwhile belongs to the next round.
    todo = db.execute(waiting.order_by(Ticket.created_at, Ticket.id)).all()
    db.commit()
    if todo:
        fields = [s for s in sources.values() if s]
        try:
            with open_servicenow(get_settings(), where) as snow:
                for start in range(0, len(todo), BATCH):
                    part = {number: id_ for id_, number in todo[start : start + BATCH]}
                    records = snow.read(list(part), fields)
                    tables = _read_rows(snow, records, rule_map)
                    for number, id_ in part.items():
                        rows = tables.get(number, ([], ""))
                        _take_over(db, id_, records.get(number), sources, found, rows, rule_map)
                    db.commit()
        except Exception as exc:
            db.rollback()
            _not_read(db, integration_id, exc)
            raise
        integrations.set_outcome(
            db, integration_id, error=None, detail=f"{found['tickets']:,} tickets read", synced=True
        )
    return found


def _safe(exc: Exception) -> str:
    return (
        str(exc)[:500]
        if isinstance(exc, ConnectorError | VaultError)
        else "The Hub failed. An administrator can see why."
    )


def _not_read(db: Session, integration_id: uuid.UUID, exc: Exception) -> None:
    """A passing problem is tried again a few times. A refused account never is: that could lock it."""
    again = getattr(exc, "temporary", False)
    waiting = (Ticket.integration_id == integration_id) & (Ticket.fetch_state == "waiting")
    attempts = Ticket.fetch_attempts + 1
    db.execute(
        update(Ticket)
        .where(waiting)
        .values(fetch_attempts=attempts, fetch_error=_safe(exc))
        .execution_options(synchronize_session=False)
    )
    given_up = waiting if not again else waiting & (Ticket.fetch_attempts >= MAX_ATTEMPTS)
    db.execute(update(Ticket).where(given_up).values(fetch_state="failed").execution_options(synchronize_session=False))
    db.commit()


def _read_rows(
    snow: ServiceNow, records: dict[str, Record], rule_map: dict[str, str]
) -> dict[str, tuple[list[Row], str]]:
    """By ticket number: the rules of the ticket, or why there are none."""
    ids = {sys_id: number for number, r in records.items() if (sys_id := r.get("sys_id", {}).get("value"))}
    result: dict[str, tuple[list[Row], str]] = {}
    listed = list(ids)
    for start in range(0, len(listed), ROW_BATCH):
        part = listed[start : start + ROW_BATCH]
        try:
            rows = snow.read_rows(part)
        except AccessDenied:
            return dict.fromkeys(records, ([], "Network rules: the account may not read the tables of the order form"))
        for sys_id in part:
            result[ids[sys_id]] = _choose(rows.get(sys_id, []), rule_map)
    return result


def _choose(rows: list[Row], rule_map: dict[str, str]) -> tuple[list[Row], str]:
    """An order form may hold several tables. Only one is the table of rules."""
    if wanted := rule_map.get("table"):
        rows = [r for r in rows if r.table == wanted]
        tables = {wanted} if rows else set()
    else:
        titles: dict[str, dict[str, str]] = {}
        for r in rows:
            titles.setdefault(r.table, {}).update({c["name"]: c["label"] for c in r.cells})
        tables = {t for t, names in titles.items() if looks_like_rules(names, rule_map)}
    if len(tables) > 1:
        return [], f"Network rules: the ticket has more than one table of rules ({', '.join(sorted(tables))})"
    chosen = [r for r in rows if r.table in tables and any(c["value"].strip() for c in r.cells)]
    if len(chosen) > MAX_RULES:
        return [], f"Network rules: the ticket has {len(chosen)} rules, and the Hub handles at most {MAX_RULES}"
    return chosen, ""


def _own_rule(record: Record, sources: dict[str, str]) -> list[Row]:
    """A ticket without a table asks for one rule, in its own fields."""
    names = {
        "sources": "source_ip", "destinations": "destination_ip", "protocol": "destination_type",
        "ports": "destination_port", "business_justification": "justification",
    }  # fmt: skip
    cells = []
    for code, name in names.items():
        found = record.get(sources.get(code, ""), {})
        value = (found.get("display_value") or found.get("value") or "").strip()
        cells.append({"name": name, "label": BY_CODE[code].label, "value": value})
    return [Row("", "", tuple(cells))] if cells[0]["value"] or cells[1]["value"] else []


def _keep_rules(db: Session, row: Ticket, rows: list[Row], rule_map: dict[str, str], *, table: bool) -> list[Any]:
    """Brings the stored rules in line with ServiceNow. Returns what changed, for the history."""
    known = list(
        db.scalars(select(TicketRule).where(TicketRule.ticket_id == row.id).order_by(TicketRule.number)).unique()
    )
    active = [r for r in known if r.removed_at is None]
    digests = [digest(r.cells) for r in rows]
    origin = "table" if table else "ticket"
    matches = match_rows(
        # A line that was gone and is back gets its old number again.
        [
            (r, r.row_reference, r.digest)
            for r in sorted(known, key=lambda r: r.removed_at is not None)
            if r.origin == origin
        ],
        [(r.reference if table else "", d) for r, d in zip(rows, digests, strict=True)],
    )
    number = max((r.number for r in known), default=0)
    changes: list[Any] = []
    kept = set()
    trouble = 0
    for given, mark, match in zip(rows, digests, matches, strict=True):
        parsed = parse_rule(given.cells, rule_map if table else {})
        rule = match
        if rule is None:
            number += 1
            rule = TicketRule(id=uuid.uuid4(), ticket_id=row.id, number=number, origin=origin)
            db.add(rule)
            changes.append({"field": f"Rule {number}", "before": "", "after": _in_words(parsed)})
        elif rule.removed_at is not None:
            rule.removed_at = None
            changes.append(
                {"field": f"Rule {rule.number}", "before": "No longer requested", "after": _in_words(parsed)}
            )
        elif rule.digest != mark:
            changes.append({"field": f"Rule {rule.number}", "before": _in_words(rule), "after": _in_words(parsed)})
        if rule.digest != mark or match is None:
            # The old result was about something else.
            rule.validation_status = rule.path_status = rule.validated_at = None
        kept.add(rule.id)
        rule.row_reference, rule.digest, rule.original = given.reference if table else "", mark, list(given.cells)
        for name in ("sources", "destinations", "fqdns", "services", "source_unknown", "destination_unknown",
                     "ssl_bypass", "entry", "missing", "problems", "notes", "fingerprint"):  # fmt: skip
            setattr(rule, name, getattr(parsed, name))
        for name, text in parsed.texts.items():
            setattr(rule, name, text)
        # For a ticket with its own fields, what is missing is already said at the ticket.
        trouble += bool(parsed.problems or (parsed.missing and table))
    for rule in active:
        if rule.id not in kept:
            rule.removed_at = utcnow()
            changes.append({"field": f"Rule {rule.number}", "before": _in_words(rule), "after": "No longer requested"})
    row.rule_count, row.rule_trouble = len(rows), trouble
    return changes


def _in_words(r: ParsedRule | TicketRule) -> str:
    return (
        f"{', '.join(r.sources) or '?'} to {', '.join([*r.destinations, *r.fqdns]) or '?'}, "
        f"{', '.join(r.services) or 'no port'}"
    )


def _take_over(
    db: Session, ticket_id: uuid.UUID, record: Record | None, sources: dict[str, str], found: dict[str, int],
    rows: tuple[list[Row], str], rule_map: dict[str, str],
) -> None:  # fmt: skip
    row = db.scalar(select(Ticket).where(Ticket.id == ticket_id).with_for_update(of=Ticket))
    if row is None:
        return  # removed in the meantime
    row.fetch_attempts = 0
    if record is None or not record.get("sys_id", {}).get("value"):
        found["not_found"] += 1
        if row.fetch_error != _GONE:
            _event(db, row.id, "not_found", "in", outcome="failed", detail=_GONE)
        row.fetch_state, row.fetch_error = "not_found", _GONE
        return
    found["tickets"] += 1
    table, trouble = rows
    skip = list(IN_RULES) if table or trouble else []
    # Once the rules carry reasons, a rule without one reports it itself.
    if trouble or (table and any(parse_rule(r.cells, rule_map).texts["justification"] for r in table)):
        skip.append("business_justification")
    new = parse(record, sources, in_rules=skip)
    if trouble:
        new.problems.append(trouble)
    differences = _differences(row, new)
    first = row.first_read_at is None
    # When the table cannot be read, the rules of the last time stay.
    rules = [] if trouble else _keep_rules(db, row, table or _own_rule(record, sources), rule_map, table=bool(table))
    found["rules"] += row.rule_count
    # A ticket without a table shows the same values in its own fields.
    if table or row.first_read_at is None:
        differences += rules
    for code, value in new.values.items():
        setattr(row, code, value if value is not None or code in _NULLABLE else "")
    row.missing, row.problems, row.original = new.missing, new.problems, new.original
    row.sys_id = record["sys_id"]["value"]
    row.source_updated_at = record.get("sys_updated_on", {}).get("value", "")[:40] or None
    row.fetch_state, row.fetch_error, row.last_read_at = "ok", None, utcnow()
    if first:
        row.first_read_at = row.last_read_at
        if row.status == "imported":
            row.status = "details_retrieved"
        row.revision += 1
        want_validation(row)
        _event(
            db,
            row.id,
            "retrieved",
            "in",
            detail=f"{row.rule_count} network {'rule' if row.rule_count == 1 else 'rules'}. "
            f"Ticket status in ServiceNow: {row.servicenow_state or 'empty'}",
        )
    elif differences:
        found["changed"] += 1
        row.revision += 1
        want_validation(row)
        _event(db, row.id, "changed", "in", changes=differences)


def want_validation(row: Ticket) -> None:
    """The results so far no longer describe this ticket."""
    row.validation_state, row.validation_wanted_at = "waiting", utcnow()
    if row.status in VALIDATED:
        row.status = "pending_validation"
    elif row.status_before_hold in VALIDATED:
        row.status_before_hold = "pending_validation"


_GONE = "ServiceNow has no ticket with this number, or the account may not see it."
_NULLABLE = {f.code for f in FIELDS if f.kind in ("date", "environment")}


def _differences(row: Ticket, new: Parsed) -> list[dict[str, Any]]:
    def shown(value: Any) -> str:
        return ", ".join(value) if isinstance(value, list) else "" if value is None else str(value)

    return [
        {"field": BY_CODE[code].label, "before": shown(getattr(row, code)), "after": shown(value)}
        for code, value in new.values.items()
        if shown(getattr(row, code)) != shown(value)
    ]


def send_comments(db: Session, integration_id: uuid.UUID) -> dict[str, Any]:
    where = integrations.get(db, integration_id)
    ids = list(
        db.scalars(
            select(TicketComment.id)
            .join(Ticket, Ticket.id == TicketComment.ticket_id)
            .where(Ticket.integration_id == integration_id, TicketComment.state == "waiting")
            .order_by(TicketComment.created_at, TicketComment.id)
        )
    )
    db.commit()
    result = {"sent": 0, "failed": 0}
    if not ids:
        return result
    trouble: Exception | None = None
    try:
        with open_servicenow(get_settings(), where, "write") as snow:
            for id_ in ids:
                note = db.get(TicketComment, id_)
                if note is None:
                    continue
                trouble = _send(db, snow, note) or trouble
                result["sent" if note.state == "sent" else "failed"] += 1
                if trouble and getattr(trouble, "temporary", False):
                    break  # the rest would only wait for the same answer
    except Exception as exc:
        # No connection was made at all, so nothing was written.
        db.rollback()
        _none_sent(db, ids, exc)
        raise
    if trouble:
        raise trouble
    return result


def _none_sent(db: Session, ids: list[uuid.UUID], exc: Exception) -> None:
    again = getattr(exc, "temporary", False)
    for note in db.scalars(select(TicketComment).where(TicketComment.id.in_(ids), TicketComment.state == "waiting")):
        if again:
            note.error = _safe(exc)
        else:
            _give_up(db, note, _safe(exc))
    db.commit()


def _give_up(db: Session, note: TicketComment, text: str, state: str = "failed") -> None:
    note.state, note.error = state, text[:500]
    _event(db, note.ticket_id, "note_failed", "out", outcome="failed", actor=note.author.display_name, detail=text)
    notifications.notify(
        db, [note.author_id], title=f"Work note not confirmed: {note.ticket.number}", body=text, severity="warning",
        link=f"/tickets/{note.ticket_id}",
    )  # fmt: skip


def _send(db: Session, snow: ServiceNow, note: TicketComment) -> Exception | None:
    """One note, one transaction. Returns the problem, if there was one."""
    sys_id = note.ticket.sys_id or ""
    try:
        there = snow.has_work_note(sys_id, note.reference) if note.attempts else False
        if there is None:
            _give_up(db, note, _LOST, "uncertain")
            db.commit()
            return None
        if not there:
            # Counted before sending: if this process dies now, the next attempt looks first.
            note.attempts += 1
            db.commit()
            snow.add_work_note(
                sys_id, f"{note.body}\n\n{note.author.display_name}, Network Security Hub, {note.reference}"
            )
        note.state, note.sent_at, note.error = "sent", utcnow(), None
        _event(db, note.ticket_id, "note_sent", "out", actor=note.author.display_name, detail=note.body)
    except ConnectorError as exc:
        note.error = _safe(exc)
        if not exc.temporary or note.attempts >= MAX_ATTEMPTS:
            _give_up(db, note, _safe(exc))
        db.commit()
        return exc
    db.commit()
    return None


_LOST = (
    "The answer of an earlier attempt was lost, and this account cannot read work notes. "
    "Look in ServiceNow before writing it again."
)


def work_waiting(db: Session) -> list[tuple[str, uuid.UUID]]:
    """What the schedule has to start: a job may have ended just before new work arrived."""
    ready = {i.id for i in integrations.ready_to_sync(db) if i.type == SERVICENOW}
    reading = select(Ticket.integration_id).where(Ticket.fetch_state == "waiting").distinct()
    notes = (
        select(Ticket.integration_id)
        .join(TicketComment, TicketComment.ticket_id == Ticket.id)
        .where(TicketComment.state == "waiting")
        .distinct()
    )
    checking = select(Ticket.integration_id).where(Ticket.validation_state == "waiting").distinct()
    return [
        *(("tickets.fetch", i) for i in db.scalars(reading) if i in ready),
        *(("tickets.notes", i) for i in db.scalars(notes) if i in ready),
        # Needs no connection, so a broken one does not stop it.
        *(("tickets.validate", i) for i in db.scalars(checking)),
    ]
