from datetime import date, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.core.concurrency import expected_version
from app.core.export import FileFormat, check_size, download
from app.core.pagination import Page, PageParams, page_params
from app.modules.assessment import application as assessment
from app.modules.assessment import workflow
from app.modules.assessment.application import WINDOWS, Configured, FindingFilter
from app.modules.assessment.checks import CHECKS
from app.modules.assessment.infrastructure import Finding, RuleUsageState
from app.modules.identity import application as identity
from app.modules.identity.dependencies import Db, require
from app.modules.identity.domain import Principal
from app.modules.jobs import application as jobs
from app.modules.jobs.api import JobOut, get_enqueue
from app.modules.policies.api import FirewallRef
from app.modules.policies.application import RuleFilter, Where
from app.modules.policies.infrastructure import PolicyRule

router = APIRouter(tags=["Assessment"])

CanView = Annotated[Principal, Depends(require("analysis:view"))]
CanWork = Annotated[Principal, Depends(require("finding:manage"))]
Params = Annotated[PageParams, Depends(page_params)]
Version = Annotated[int, Depends(expected_version)]
Severity = Literal["critical", "high", "medium", "low", "info"]
Status = Literal[
    "open", "under_review", "remediation_requested", "exception_requested", "accepted", "fixed", "closed"
]  # fmt: skip
Counts = dict[Severity, int]
Comment = Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000)]
NeededComment = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=4000)]


class PersonOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    display_name: str


class EvidenceOut(BaseModel):
    label: str
    value: str


class ExceptionOut(BaseModel):
    reason: str
    until: date
    requested_by: str | None
    approved_by: str | None


class FindingOut(BaseModel):
    id: UUID
    code: str
    rule_id: UUID
    rule_uuid: str | None
    rule_name: str
    rule_kind: Literal["security", "nat"]
    rule_removed: bool
    device_group: str
    # The first few. The count is complete, and one finding lists them all.
    firewalls: list[FirewallRef]
    firewall_count: int
    check: str
    title: str
    category: str
    severity: Severity
    reason: str
    evidence: list[EvidenceOut]
    remediation: str
    first_detected_at: datetime
    last_detected_at: datetime
    status: Status
    detected: bool
    occurrences: int
    assignee: PersonOut | None
    ticket: str | None
    due_on: date | None
    exception: ExceptionOut | None
    revision: int
    data_origin: Literal["live", "simulated", "demo"]

    @classmethod
    def of(cls, f: Finding, where: Where, limit: int | None = 3) -> "FindingOut":
        check, firewalls, rule = CHECKS.get(f.check_code), where.firewalls(f.rule), f.rule
        same = {n: getattr(f, n) for n in cls.model_fields if hasattr(f, n) and n not in ("evidence", "assignee")}
        return cls.model_validate(
            same
            | {
                "rule_uuid": rule.uuid,
                "rule_name": rule.name,
                "rule_kind": rule.kind,
                "rule_removed": rule.removed_at is not None,
                "device_group": rule.scope.name,
                "firewalls": [FirewallRef.of(x) for x in firewalls[:limit]],
                "firewall_count": len(firewalls),
                "check": f.check_code,
                "title": check.title if check else f.check_code,
                "category": check.category if check else "Other",
                "remediation": check.remediation if check else "",
                "evidence": [EvidenceOut(label=e[0], value=e[1]) for e in f.evidence],
                "assignee": PersonOut.model_validate(f.assignee) if f.assignee else None,
                "exception": ExceptionOut(
                    reason=f.exception_reason,
                    until=f.exception_until,
                    requested_by=f.requester.display_name if f.requester else None,
                    approved_by=f.approver.display_name if f.approver else None,
                )
                if f.exception_reason and f.exception_until
                else None,
                "data_origin": rule.data_origin,
            }
        )


class FindingEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    at: datetime
    kind: str
    actor: str | None
    comment: str
    details: dict[str, Any]


class CheckOut(BaseModel):
    code: str
    title: str
    category: str
    description: str
    remediation: str
    enabled: bool
    severity: Severity
    default_severity: Severity
    params: dict[str, Any]
    default_params: dict[str, Any]
    revision: int

    @classmethod
    def of(cls, c: Configured) -> "CheckOut":
        k = c.check
        return cls(
            code=k.code, title=k.title, category=k.category, description=k.description, remediation=k.remediation,
            enabled=c.enabled, severity=c.severity, default_severity=k.severity,  # type: ignore[arg-type]
            params=c.params.model_dump(), default_params=k.params().model_dump(), revision=c.revision,
        )  # fmt: skip


class CheckIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool
    severity: Severity
    params: dict[str, Any] = {}


class PlaceOut(BaseModel):
    severity: Counts


class FirewallPlace(PlaceOut):
    id: UUID
    hostname: str
    environment: str | None


class EnvironmentPlace(PlaceOut):
    environment: str | None


class AssessmentSummary(BaseModel):
    assessed_at: datetime | None
    rules: int
    severity: Counts
    check: dict[str, int]
    status: dict[str, int]
    unused_90_days: int
    firewalls: list[FirewallPlace]
    environments: list[EnvironmentPlace]


class TrendPoint(BaseModel):
    day: date
    severity: Counts
    rules: int
    unused_90_days: int


class WindowOut(BaseModel):
    days: int
    used: int
    unused: int
    unknown: int


class UsageDayOut(BaseModel):
    day: date
    hits: int
    rules: int


class UsageSummary(BaseModel):
    windows: list[WindowOut]
    states: dict[str, int]
    days: list[UsageDayOut]


UsageState = Literal["used", "previously_used", "never_used", "no_counter"]


class RuleUsage(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    state: UsageState
    last_hit_at: datetime | None
    idle_since: datetime | None
    counting_since: datetime | None
    complete: bool
    missing: list[str]
    logs_traffic: bool
    assessed_at: datetime

    @classmethod
    def of(cls, u: RuleUsageState, where: Where) -> "RuleUsage":
        # Only the names of firewalls that this user may see.
        known = {f.hostname for f, _, _ in where.members}
        found = {n: getattr(u, n) for n in RuleUsage.model_fields}
        return RuleUsage.model_validate(found | {"missing": [m for m in u.missing if m in known]})


class UsageRow(RuleUsage):
    rule_id: UUID
    rule_name: str
    device_group: str
    firewalls: list[FirewallRef]
    firewall_count: int
    action: str | None
    hit_count: int | None
    owner: str | None
    application_name: str | None
    data_origin: Literal["live", "simulated", "demo"]

    @classmethod
    def join(cls, r: PolicyRule, u: RuleUsageState, where: Where) -> "UsageRow":
        firewalls = where.firewalls(r)
        return cls.model_validate(
            RuleUsage.of(u, where).model_dump()
            | {n: getattr(r, n) for n in ("action", "hit_count", "owner", "application_name", "data_origin")}
            | {"rule_id": r.id, "rule_name": r.name, "device_group": r.scope.name, "firewall_count": len(firewalls)}
            | {"firewalls": [FirewallRef.of(f) for f in firewalls[:3]]}
        )


# -- overview


@router.get("/assessment/summary", summary="Numbers for the rule analysis dashboard")
def summary(db: Db, _: CanView) -> AssessmentSummary:
    run, now = assessment.last_run(db), assessment.overview(db)
    return AssessmentSummary.model_validate(
        {
            "assessed_at": run.started_at if run else None,
            "rules": assessment.rule_count(db),
            "unused_90_days": next(w["unused"] for w in assessment.usage_summary(db)["windows"] if w["days"] == 90),
        }
        | vars(now)
    )


@router.get("/assessment/trend", summary="Open findings per day, from the last assessment of each day")
def trend(db: Db, principal: CanView, days: Annotated[int, Query(ge=7, le=730)] = 90) -> list[TrendPoint]:
    if principal.limited:
        return []  # the stored numbers cover all firewalls
    return [
        TrendPoint(day=day, severity=m["severity"], rules=m["rules"], unused_90_days=m["unused"]["90"])
        for day, m in assessment.trend(db, days)
    ]


@router.post("/assessment/run", summary="Assess all rules now", status_code=202)
def run(db: Db, principal: CanWork, enqueue: Annotated[jobs.Enqueue, Depends(get_enqueue)]) -> JobOut:
    return JobOut.of(jobs.start(db, "assessment.run", enqueue, principal=principal))


@router.get("/assessment/checks", summary="The security checks and their settings")
def list_checks(db: Db, _: CanView) -> list[CheckOut]:
    return [CheckOut.of(c) for c in assessment.configured(db)]


@router.put("/assessment/checks/{code}", summary="Change a check (needs If-Match)")
def edit_check(
    code: str,
    body: CheckIn,
    db: Db,
    principal: Annotated[Principal, Depends(require("assessment:manage"))],
    version: Version,
) -> CheckOut:
    return CheckOut.of(
        assessment.configure(
            db, principal, code, version, enabled=body.enabled, severity=body.severity, params=body.params
        )
    )


# -- usage


@router.get("/rule-usage/summary", summary="Used and unused rules for 30, 60, 90 and 180 days")
def usage_summary(db: Db, _: CanView, days: Annotated[int, Query(ge=7, le=365)] = 90) -> UsageSummary:
    daily = [UsageDayOut(day=d, hits=h, rules=n) for d, h, n in assessment.utilisation(db, days)]
    return UsageSummary.model_validate(assessment.usage_summary(db) | {"days": daily})


@router.get("/rule-usage", summary="Enabled rules with what their counters prove")
def list_usage(
    db: Db,
    _: CanView,
    params: Params,
    days: Annotated[int, Query(description="30, 60, 90 or 180")] = 90,
    result: Literal["used", "unused", "unknown"] | None = None,
    state: UsageState | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    firewall: UUID | None = None,
    environment: Annotated[str | None, Query(max_length=20)] = None,
) -> Page[UsageRow]:
    window = days if days in WINDOWS else 90
    chosen = RuleFilter(q=q, firewall=firewall, environment=environment)
    rows, cursor = assessment.list_usage(db, params, chosen, days=window, result=result, state=state)
    where = Where.load(db)
    return Page(items=[UsageRow.join(r, u, where) for r, u in rows], next_cursor=cursor)


@router.get("/rule-usage/{rule_id}", summary="What the counters prove about one rule")
def rule_usage(rule_id: UUID, db: Db, _: CanView) -> RuleUsage | None:
    found = assessment.usage_of(db, rule_id)
    return RuleUsage.of(found, Where.load(db)) if found else None


# -- findings


def _filters(
    q: Annotated[str | None, Query(max_length=100)] = None,
    severity: Severity | None = None,
    status: Status | Literal["active"] | None = None,
    check: Annotated[str | None, Query(max_length=50)] = None,
    category: Annotated[str | None, Query(max_length=50)] = None,
    rule: UUID | None = None,
    firewall: UUID | None = None,
    environment: Annotated[str | None, Query(max_length=20)] = None,
    assignee: Annotated[str | None, Query(pattern=r"^(me|none|[0-9a-fA-F-]{36})$")] = None,
) -> FindingFilter:
    return FindingFilter(q, severity, status, check, category, rule, firewall, environment, assignee)


Filters = Annotated[FindingFilter, Depends(_filters)]


@router.get("/findings", summary="List findings, the most severe first")
def list_findings(db: Db, principal: CanView, filters: Filters, params: Params) -> Page[FindingOut]:
    rows, cursor = assessment.list_findings(db, params, filters, principal.user_id)
    where = Where.load(db)
    return Page(items=[FindingOut.of(f, where) for f in rows], next_cursor=cursor)


class FindingCount(BaseModel):
    count: int


@router.get("/findings/count", summary="How many findings match the filters")
def count(db: Db, principal: CanView, filters: Filters) -> FindingCount:
    return FindingCount(count=assessment.count_findings(db, filters, principal.user_id))


_COLUMNS = (
    "Finding", "Rule Name", "Rule ID", "Firewall Name", "Device Group", "Risk Category", "Check", "Risk Severity",
    "Detection Reason", "Evidence", "Recommended Remediation", "First Detected", "Last Detected", "Finding Status",
    "Still Detected", "Assigned To", "Ticket", "Due Date", "Exception Reason", "Exception Until", "Data",
)  # fmt: skip


@router.get("/findings/export", summary="Download findings as Excel or CSV", response_class=Response)
def export(
    db: Db,
    principal: Annotated[Principal, Depends(require("data:export"))],
    _: CanView,
    filters: Filters,
    format: FileFormat = "xlsx",
) -> Response:
    check_size(assessment.count_findings(db, filters, principal.user_id))
    where = Where.load(db)
    rows = [FindingOut.of(f, where, None) for f in assessment.export_findings(db, filters, principal.user_id)]
    table = [
        [
            f.code, f.rule_name, f.rule_uuid or str(f.rule_id), ", ".join(x.hostname for x in f.firewalls),
            f.device_group, f.category, f.title, f.severity, f.reason,
            "\n".join(f"{e.label}: {e.value}" for e in f.evidence), f.remediation, f.first_detected_at,
            f.last_detected_at, f.status.replace("_", " "), f.detected,
            f.assignee.display_name if f.assignee else None, f.ticket, f.due_on,
            f.exception.reason if f.exception else None, f.exception.until if f.exception else None, f.data_origin,
        ]
        for f in rows
    ]  # fmt: skip
    identity.record(
        db, principal, "data.export", resource_type="finding",
        details={"rows": len(rows), "filters": {k: str(v) for k, v in vars(filters).items() if v}},
    )  # fmt: skip
    db.commit()
    return download("findings", _COLUMNS, table, format)


@router.get("/findings/assignees", summary="Who can work on findings")
def list_assignees(db: Db, _: CanWork) -> list[PersonOut]:
    return [PersonOut.model_validate(u) for u in workflow.assignees(db)]


@router.get("/findings/{finding_id}", summary="One finding")
def get_finding(finding_id: UUID, db: Db, _: CanView) -> FindingOut:
    return _one(db, assessment.get_finding(db, finding_id))


def _one(db: Db, f: Finding) -> FindingOut:
    return FindingOut.of(f, Where.load(db), None)


@router.get("/findings/{finding_id}/history", summary="Everything that happened to a finding")
def history(finding_id: UUID, db: Db, _: CanView, params: Params) -> Page[FindingEventOut]:
    rows, cursor = assessment.history(db, finding_id, params)
    return Page(items=[FindingEventOut.model_validate(e) for e in rows], next_cursor=cursor)


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AssignIn(_In):
    user_id: UUID | None


class CommentIn(_In):
    comment: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]


class StatusIn(_In):
    status: Literal["open", "under_review", "remediation_requested"]
    comment: Comment = ""
    ticket: Annotated[str, StringConstraints(strip_whitespace=True, max_length=100)] | None = None
    due_on: date | None = None


class ExceptionIn(_In):
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=10, max_length=4000)]
    until: date


class DecisionIn(_In):
    approve: Annotated[bool, Field(description="False refuses the exception")]
    comment: Comment = ""


class CloseIn(_In):
    comment: Annotated[NeededComment, Field(description="How the fix was validated")]


@router.post("/findings/{finding_id}/assign", summary="Assign a finding (needs If-Match)")
def assign(finding_id: UUID, body: AssignIn, db: Db, principal: CanWork, version: Version) -> FindingOut:
    return _one(db, workflow.assign(db, principal, finding_id, version, body.user_id))


@router.post("/findings/{finding_id}/comments", summary="Add a comment")
def comment(finding_id: UUID, body: CommentIn, db: Db, principal: CanWork) -> FindingOut:
    return _one(db, workflow.comment(db, principal, finding_id, body.comment))


@router.post("/findings/{finding_id}/status", summary="Change the status (needs If-Match)")
def set_status(finding_id: UUID, body: StatusIn, db: Db, principal: CanWork, version: Version) -> FindingOut:
    f = workflow.set_status(
        db, principal, finding_id, version, body.status, text=body.comment, ticket=body.ticket or None,
        due_on=body.due_on,
    )  # fmt: skip
    return _one(db, f)


@router.post("/findings/{finding_id}/exception", summary="Ask for a risk exception (needs If-Match)")
def request_exception(
    finding_id: UUID,
    body: ExceptionIn,
    db: Db,
    principal: Annotated[Principal, Depends(require("exception:create"))],
    version: Version,
) -> FindingOut:
    f = workflow.request_exception(db, principal, finding_id, version, reason=body.reason, until=body.until)
    return _one(db, f)


@router.post("/findings/{finding_id}/exception/decision", summary="Approve or refuse an exception (needs If-Match)")
def decide_exception(
    finding_id: UUID,
    body: DecisionIn,
    db: Db,
    principal: Annotated[Principal, Depends(require("exception:approve"))],
    version: Version,
) -> FindingOut:
    f = workflow.decide_exception(db, principal, finding_id, version, approve=body.approve, text=body.comment)
    return _one(db, f)


@router.post("/findings/{finding_id}/close", summary="Close a finding after validation (needs If-Match)")
def close(finding_id: UUID, body: CloseIn, db: Db, principal: CanWork, version: Version) -> FindingOut:
    return _one(db, workflow.close(db, principal, finding_id, version, body.comment))
