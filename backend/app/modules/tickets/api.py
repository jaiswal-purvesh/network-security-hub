import base64
import binascii
import uuid
from datetime import date, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.core.concurrency import expected_version
from app.core.errors import Unprocessable
from app.core.export import FileFormat, check_size, download
from app.core.pagination import Page, PageParams, page_params
from app.modules.firewalls.domain import ENVIRONMENTS
from app.modules.identity import application as identity
from app.modules.identity.dependencies import Db, require
from app.modules.identity.domain import Principal
from app.modules.jobs import application as jobs
from app.modules.jobs.api import get_enqueue
from app.modules.tickets import application as tickets
from app.modules.tickets import files
from app.modules.tickets.domain import BY_CODE, FIELDS, NOT_PAUSABLE, STATUSES, read_numbers
from app.modules.tickets.infrastructure import Ticket, TicketComment
from app.modules.tickets.rules import RULE_FIELDS

router = APIRouter(tags=["Tickets"])
CanView = Annotated[Principal, Depends(require("ticket:view"))]
CanManage = Annotated[Principal, Depends(require("ticket:manage"))]
CanComment = Annotated[Principal, Depends(require("ticket:comment"))]
CanConfigure = Annotated[Principal, Depends(require("ticket:configure"))]
Enqueue = Annotated[jobs.Enqueue, Depends(get_enqueue)]
Version = Annotated[int, Depends(expected_version)]
TicketStatus = Literal[
    "imported", "details_retrieved", "pending_validation", "validation_passed", "validation_failed",
    "pending_network_approval", "network_approved", "poa_generated", "pending_poa_approval", "poa_approved",
    "scheduled", "deployment_in_progress", "deployment_successful", "deployment_failed", "rollback_in_progress",
    "rolled_back", "rejected", "on_hold",
]  # fmt: skip
TicketEnvironment = Literal["production", "dr", "uat", "test", "development", "lab"]
FetchState = Literal["waiting", "ok", "not_found", "failed"]

ValidationStatus = Literal["pass", "fail", "warning", "unverified"]
PathStatus = Literal["complete", "none", "unknown"]


class TicketRow(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    number: str
    status: TicketStatus
    servicenow_state: str
    data_origin: Literal["live", "simulated", "demo"]
    servicenow: str
    request_number: str
    short_description: str
    requested_by: str
    application: str
    sources: list[str]
    destinations: list[str]
    protocol: str
    ports: str
    environment: TicketEnvironment | None
    start_on: date | None
    end_on: date | None
    missing: list[str]  # labels of needed fields that are empty
    problems: list[str]
    rule_count: int
    rule_trouble: int
    validation_state: Literal["none", "waiting", "done", "failed"]
    validation_counts: dict[ValidationStatus, int]
    validated_at: datetime | None
    fetch_state: FetchState
    fetch_error: str | None
    last_read_at: datetime | None
    added_by: str
    created_at: datetime

    @classmethod
    def facts(cls, t: Ticket) -> dict[str, Any]:
        fields = {f: getattr(t, f) for f in TicketRow.model_fields if hasattr(t, f)}
        return fields | {
            "servicenow": t.integration.name,
            "added_by": t.added_by.display_name,
            "missing": [BY_CODE[c].label for c in t.missing if c in BY_CODE],
        }

    @classmethod
    def of(cls, t: Ticket) -> "TicketRow":
        return cls.model_validate(cls.facts(t))


class OriginalField(BaseModel):
    code: str
    label: str
    source: str
    value: str


class FieldChange(BaseModel):
    field: str
    before: str
    after: str


class TicketEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    at: datetime
    kind: str
    direction: Literal["in", "out", "hub"]
    outcome: Literal["ok", "failed"]
    actor: str | None
    detail: str
    changes: list[FieldChange]


class TicketCommentOut(BaseModel):
    id: uuid.UUID
    author: str
    body: str
    state: Literal["waiting", "sent", "failed", "uncertain"]
    error: str | None
    reference: str
    created_at: datetime
    sent_at: datetime | None

    @classmethod
    def of(cls, c: TicketComment) -> "TicketCommentOut":
        fields = {f: getattr(c, f) for f in cls.model_fields if f != "author"}
        return cls(**fields, author=c.author.display_name)


class LinkedRule(BaseModel):
    id: uuid.UUID
    name: str
    device_group: str
    enabled: bool


class LinkedChange(BaseModel):
    id: uuid.UUID
    code: str
    status: str
    device_group: str


class TicketOut(TicketRow):
    requested_by_email: str
    assignment_group: str
    business_justification: str
    source_network: str
    destination_network: str
    criticality: str
    additional_requirements: str
    hold_reason: str
    source_updated_at: str | None
    first_read_at: datetime | None
    original: list[OriginalField]
    revision: int
    events: list[TicketEventOut]
    comments: list[TicketCommentOut]
    changes: list[LinkedChange]
    rules: list[LinkedRule]
    can_hold: bool
    can_remove: bool
    # Why no work note can be written, or null when it can.
    notes_blocked: str | None


def _detail(db: Db, principal: Principal, t: Ticket) -> TicketOut:
    where = t.integration
    blocked = None
    if t.sys_id is None:
        blocked = "The Hub has not found this ticket in ServiceNow yet."
    elif where.data_origin == "live" and not where.credential("write"):
        blocked = "This ServiceNow is connected for reading only."
    changes = tickets.linked_changes(db, t) if principal.can("change:view") else []
    rules = tickets.linked_rules(db, t) if principal.can("policy:view") else []
    extra = {f: getattr(t, f) for f in TicketOut.model_fields if hasattr(t, f) and f not in TicketRow.model_fields}
    return TicketOut.model_validate(
        TicketRow.facts(t)
        | extra
        | {
            "events": [TicketEventOut.model_validate(e) for e in tickets.events(db, t)],
            "comments": [TicketCommentOut.of(c) for c in tickets.comments(db, t)],
            "changes": [
                LinkedChange(id=c.id, code=c.code, status=c.status, device_group=c.scope.name) for c in changes
            ],
            "rules": [
                LinkedRule(id=r.id, name=r.name, device_group=r.scope.name, enabled=r.enabled) for r in rules
            ],
            "can_hold": t.status not in NOT_PAUSABLE,
            "can_remove": t.first_read_at is None,
            "notes_blocked": blocked,
        }
    )  # fmt: skip


def _filter(
    q: Annotated[str, StringConstraints(strip_whitespace=True, max_length=100), Query()] = "",
    status: TicketStatus | None = None,
    environment: TicketEnvironment | None = None,
    integration: uuid.UUID | None = None,
    view: Literal["attention", "mine"] | None = None,
) -> tickets.TicketFilter:
    return tickets.TicketFilter(q, status or "", environment or "", integration, view == "attention", view == "mine")


Filter = Annotated[tickets.TicketFilter, Depends(_filter)]


@router.get("/tickets", summary="List ServiceNow tickets")
def list_tickets(
    db: Db, principal: CanView, params: Annotated[PageParams, Depends(page_params)], f: Filter
) -> Page[TicketRow]:
    rows, cursor = tickets.list_tickets(db, principal, params, f)
    return Page(items=[TicketRow.of(t) for t in rows], next_cursor=cursor)


class TicketSummary(BaseModel):
    total: int
    rules: int
    rule_trouble: int
    waiting: int
    attention: int
    by_status: dict[TicketStatus, int]
    by_validation: dict[ValidationStatus, int]  # network rules


@router.get("/tickets/summary", summary="How many tickets are in each status")
def summary(db: Db, _: CanView) -> TicketSummary:
    return TicketSummary.model_validate(tickets.summary(db))


@router.get("/tickets/export", summary="Download the filtered tickets")
def export(
    db: Db,
    principal: Annotated[Principal, Depends(require("data:export"))],
    f: Filter,
    format: FileFormat = "xlsx",
) -> Response:
    total, stmt = tickets.for_export(db, principal, f)
    check_size(total)
    columns = [
        "RITM", "Status in the Hub", "Ticket status", "Request", "Requested by", "Assignment group", "Application",
        "Business justification", "Source", "Source network", "Destination", "Destination network", "Protocol", "Port",
        "Network rules", "Rules to clarify", "Rules passed", "Rules with a warning", "Rules not verified",
        "Rules failed",
        "Environment", "Start date", "End date", "Criticality", "Missing", "To clarify", "Last read", "Data",
    ]  # fmt: skip
    rows = (
        (
            t.number, STATUSES[t.status], t.servicenow_state, t.request_number, t.requested_by, t.assignment_group,
            t.application, t.business_justification, ", ".join(t.sources), t.source_network,
            ", ".join(t.destinations), t.destination_network, t.protocol, t.ports,
            t.rule_count, t.rule_trouble,
            *(t.validation_counts.get(k, 0) for k in ("pass", "warning", "unverified", "fail")),
            ENVIRONMENTS.get(t.environment or "", ""), t.start_on, t.end_on, t.criticality,
            ", ".join(BY_CODE[c].label for c in t.missing if c in BY_CODE), "; ".join(t.problems), t.last_read_at,
            t.data_origin,
        )
        for t in db.scalars(stmt.execution_options(yield_per=500))
    )  # fmt: skip
    answer = download("tickets", columns, rows, format)
    identity.record(db, principal, "data.export", resource_type="ticket", details={"rows": total, "format": format})
    db.commit()
    return answer


class RuleRelation(BaseModel):
    number: int
    kind: Literal["duplicate", "covered", "covers", "overlap"]


class OriginalCell(BaseModel):
    name: str
    label: str
    value: str


class TicketRuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    number: int
    code: str
    origin: Literal["table", "ticket"]
    row_reference: str | None
    action: str
    sources: list[str]
    destinations: list[str]
    fqdns: list[str]
    services: list[str]
    source_system: str
    source_system_name: str
    source_unknown: bool | None
    destination_system: str
    destination_system_name: str
    destination_unknown: bool | None
    destination_type: str
    justification: str
    ssl_bypass: bool | None
    entry: Literal["complete", "incomplete", "invalid"]
    missing: list[str]
    problems: list[str]
    notes: list[str]
    validation_status: ValidationStatus | None
    path_status: PathStatus | None
    validated_at: datetime | None
    related: list[RuleRelation]
    elsewhere: list[str]
    original: list[OriginalCell]
    created_at: datetime
    updated_at: datetime

    @classmethod
    def of(cls, t: Ticket, v: tickets.RuleView) -> "TicketRuleOut":
        fields = {f: getattr(v.rule, f) for f in cls.model_fields if hasattr(v.rule, f)}
        related = [{"number": n, "kind": k} for n, k in v.related]
        return cls.model_validate(
            fields | {"code": f"{t.number}-{v.rule.number}", "related": related, "elsewhere": v.elsewhere}
        )


@router.get("/tickets/{ticket_id}/rules", summary="The network rules of a ticket")
def rules(ticket_id: uuid.UUID, db: Db, _: CanView) -> list[TicketRuleOut]:
    t = tickets.get(db, ticket_id)
    return [TicketRuleOut.of(t, v) for v in tickets.rules(db, t)]


VALIDATION = {
    "pass": "Passed", "warning": "Warning", "unverified": "Unable to verify", "fail": "Failed", "": "Not validated",
}  # fmt: skip
PATH = {"complete": "Found", "none": "No path", "unknown": "Not known", "": ""}
_ENTRY = {"complete": "Complete", "incomplete": "Incomplete", "invalid": "Invalid"}
_RELATED = {"duplicate": "same traffic as", "covered": "covered by", "covers": "covers", "overlap": "overlaps"}


@router.get("/tickets/{ticket_id}/rules/export", summary="Download the network rules of a ticket")
def export_rules(
    ticket_id: uuid.UUID,
    db: Db,
    principal: Annotated[Principal, Depends(require("data:export"))],
    format: FileFormat = "xlsx",
) -> Response:
    t = tickets.get(db, ticket_id)
    found = [TicketRuleOut.of(t, v) for v in tickets.rules(db, t)]
    columns = [
        "Rule ID", "RITM", "Entry", "Validation", "Network path",
        "Actions", "Source IP", "Destination IP", "Destination FQDN", "Service",
        "Source System", "Source System Name", "Unable To Find Source System", "Destination System",
        "Destination System Name", "Unable To Find Destination System", "Destination Type", "Technical Justification",
        "SSL Bypass", "To clarify", "Notes", "Other rules in this RITM", "Same traffic in other RITMs", "As written",
        "Data",
    ]  # fmt: skip
    lines = (
        (
            r.code, t.number, _ENTRY[r.entry], VALIDATION[r.validation_status or ""], PATH[r.path_status or ""],
            r.action, ", ".join(r.sources), ", ".join(r.destinations),
            ", ".join(r.fqdns), ", ".join(r.services), r.source_system, r.source_system_name, r.source_unknown,
            r.destination_system, r.destination_system_name, r.destination_unknown, r.destination_type,
            r.justification, r.ssl_bypass, "; ".join([*(f"{m} is missing" for m in r.missing), *r.problems]),
            "; ".join(r.notes), "; ".join(f"{_RELATED[x.kind]} rule {x.number}" for x in r.related),
            ", ".join(r.elsewhere), "; ".join(f"{c.label or c.name}: {c.value}" for c in r.original), t.data_origin,
        )
        for r in found
    )  # fmt: skip
    answer = download(f"{t.number}-rules", columns, lines, format)
    identity.record(
        db, principal, "data.export", resource_type="ticket", resource_id=t.id,
        details={"ticket": t.number, "rows": len(found), "format": format},
    )  # fmt: skip
    db.commit()
    return answer


class NumbersIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    numbers: Annotated[list[Annotated[str, Field(max_length=100)]], Field(min_length=1, max_length=5_000)]
    integration_id: uuid.UUID | None = None
    file_name: Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)] = ""


class ImportedOut(BaseModel):
    added: list[str]
    known: list[str]
    repeated: list[str]
    invalid: list[str]


@router.post("/tickets/import", summary="Bring in tickets by number", status_code=202)
def import_tickets(body: NumbersIn, db: Db, principal: CanManage, enqueue: Enqueue) -> ImportedOut:
    done = tickets.add(db, principal, body.numbers, integration_id=body.integration_id, file_name=body.file_name)
    if done.added:
        jobs.start_or_join(db, "tickets.fetch", enqueue, done.integration_id, principal)
    return ImportedOut(added=done.added, known=done.known, repeated=done.repeated, invalid=done.invalid)


class FileIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, Field(min_length=1, max_length=200)]
    content: Annotated[str, Field(max_length=2_800_000)]  # base64


class FileOut(BaseModel):
    where: str
    numbers: list[str]
    repeated: list[str]
    invalid: list[str]


@router.post("/tickets/read-file", summary="Find ticket numbers in an Excel or CSV file. Nothing is imported")
def read_file(body: FileIn, _: CanManage) -> FileOut:
    try:
        content = base64.b64decode(body.content, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise Unprocessable("The file did not arrive complete.") from exc
    found = files.read(body.name, content)
    numbers = read_numbers(found.texts)
    return FileOut(
        where=found.where, numbers=list(numbers.valid), repeated=list(numbers.repeated),
        invalid=list(numbers.invalid)[:200],
    )  # fmt: skip


class ConnectionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    data_origin: Literal["live", "simulated", "demo"]
    status: Literal["not_connected", "connected", "error", "disabled"]
    status_detail: str | None
    last_synced_at: datetime | None
    sync_interval_minutes: int


@router.get("/tickets/connections", summary="The connected ServiceNow systems")
def connections(db: Db, _: CanView) -> list[ConnectionOut]:
    return [ConnectionOut.model_validate(i) for i in tickets.connections(db)]


@router.get("/tickets/{ticket_id}", summary="One ticket with its history")
def get(ticket_id: uuid.UUID, db: Db, principal: CanView) -> TicketOut:
    return _detail(db, principal, tickets.get(db, ticket_id))


@router.delete("/tickets/{ticket_id}", summary="Remove a number that ServiceNow does not know", status_code=204)
def remove(ticket_id: uuid.UUID, db: Db, principal: CanManage) -> None:
    tickets.remove(db, principal, ticket_id)


@router.post("/tickets/{ticket_id}/refresh", summary="Read the ticket again", status_code=202)
def refresh(ticket_id: uuid.UUID, db: Db, principal: CanManage, enqueue: Enqueue) -> TicketOut:
    row = tickets.refresh(db, principal, ticket_id)
    jobs.start_or_join(db, "tickets.fetch", enqueue, row.integration_id, principal)
    return _detail(db, principal, tickets.get(db, ticket_id))


class HoldIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=500)]


@router.post("/tickets/{ticket_id}/hold", summary="Put on hold (needs If-Match)")
def hold(ticket_id: uuid.UUID, body: HoldIn, db: Db, principal: CanManage, version: Version) -> TicketOut:
    return _detail(db, principal, tickets.hold(db, principal, ticket_id, version, body.reason))


@router.post("/tickets/{ticket_id}/resume", summary="Continue after a hold (needs If-Match)")
def resume(ticket_id: uuid.UUID, db: Db, principal: CanManage, version: Version) -> TicketOut:
    return _detail(db, principal, tickets.resume(db, principal, ticket_id, version))


class CommentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    body: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=4000)]


@router.post("/tickets/{ticket_id}/comments", summary="Write an internal work note", status_code=202)
def comment(ticket_id: uuid.UUID, body: CommentIn, db: Db, principal: CanComment, enqueue: Enqueue) -> TicketOut:
    tickets.comment(db, principal, ticket_id, body.body)
    row = tickets.get(db, ticket_id)
    jobs.start_or_join(db, "tickets.notes", enqueue, row.integration_id, principal)
    return _detail(db, principal, tickets.get(db, ticket_id))


@router.post(
    "/tickets/{ticket_id}/comments/{comment_id}/retry", summary="Send a work note again that failed", status_code=202
)
def retry(ticket_id: uuid.UUID, comment_id: uuid.UUID, db: Db, principal: CanComment, enqueue: Enqueue) -> TicketOut:
    tickets.retry_comment(db, principal, ticket_id, comment_id)
    row = tickets.get(db, ticket_id)
    jobs.start_or_join(db, "tickets.notes", enqueue, row.integration_id, principal)
    return _detail(db, principal, tickets.get(db, ticket_id))


class FieldOut(BaseModel):
    code: str
    label: str
    needed: bool
    source: str


class FieldMapOut(BaseModel):
    integration_id: uuid.UUID
    name: str
    data_origin: Literal["live", "simulated", "demo"]
    version: int
    fields: list[FieldOut]
    # The table with the network rules, and its questions. Empty: found by their titles.
    rule_table: str
    rule_fields: list[FieldOut]


def _map(found: tickets.Maps) -> FieldMapOut:
    where, sources, rule_map, version = found
    return FieldMapOut(
        integration_id=where.id, name=where.name, data_origin=where.data_origin, version=version,
        fields=[FieldOut(code=f.code, label=f.label, needed=f.needed, source=sources[f.code]) for f in FIELDS],
        rule_table=rule_map["table"],
        rule_fields=[FieldOut(code=f.code, label=f.label, needed=False, source=rule_map[f.code]) for f in RULE_FIELDS],
    )  # fmt: skip


@router.get("/ticket-fields/{integration_id}", summary="Where each ticket field is found in ServiceNow")
def fields(integration_id: uuid.UUID, db: Db, _: CanConfigure) -> FieldMapOut:
    return _map(tickets.field_map(db, integration_id))


class FieldMapIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    fields: Annotated[dict[str, Annotated[str, Field(max_length=200)]], Field(max_length=50)]
    # `table` and the rule fields. Left out: stays as it is.
    rules: Annotated[dict[str, Annotated[str, Field(max_length=80)]], Field(max_length=50)] | None = None


@router.put("/ticket-fields/{integration_id}", summary="Change where the fields are found (needs If-Match)")
def save_fields(
    integration_id: uuid.UUID, body: FieldMapIn, db: Db, principal: CanConfigure, version: Version
) -> FieldMapOut:
    return _map(tickets.save_field_map(db, principal, integration_id, version, body.fields, body.rules))
