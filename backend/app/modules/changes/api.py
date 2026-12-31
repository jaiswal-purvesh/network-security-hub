import uuid
from datetime import date, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, field_validator

from app.core.concurrency import expected_version
from app.core.export import FileFormat, check_size, download
from app.core.pagination import Page, PageParams, page_params
from app.modules.changes import application as changes
from app.modules.changes import deployment
from app.modules.changes.infrastructure import BusinessApplication, ChangeDeployment, ChangeRequest, StageSetting
from app.modules.changes.plan import pretty
from app.modules.changes.validation import Fields, blocked
from app.modules.identity import application as identity
from app.modules.identity.dependencies import Db, require
from app.modules.identity.domain import Principal
from app.modules.policies.infrastructure import PolicyRule

router = APIRouter(tags=["Changes"])
CanView = Annotated[Principal, Depends(require("change:view"))]
CanCreate = Annotated[Principal, Depends(require("change:create"))]
CanDecide = Annotated[Principal, Depends(require("change:decide"))]
CanPrepare = Annotated[Principal, Depends(require("change:implement"))]
CanRelease = Annotated[Principal, Depends(require("change:release"))]
CanConfigure = Annotated[Principal, Depends(require("change:configure"))]
Version = Annotated[int, Depends(expected_version)]
Params = Annotated[PageParams, Depends(page_params)]
ChangeStatus = Literal[
    "draft", "in_review", "rejected", "approved", "deploying", "deployed", "incomplete", "failed", "rolling_back",
    "rolled_back", "cancelled",
]  # fmt: skip
Kind = Literal["add", "modify", "disable", "remove"]
Priority = Literal["low", "normal", "high", "critical"]
Environment = Literal["production", "dr", "uat", "test", "development", "lab"]
Item = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
LongText = Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000)]
Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=2000)]


def get_enqueue_change() -> deployment.Enqueue:
    from app.worker import enqueue_change  # imported late: the worker module imports the application layer

    return enqueue_change


Enqueue = Annotated[deployment.Enqueue, Depends(get_enqueue_change)]


# -- out


class ChangePerson(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    display_name: str
    email: str


class CheckResult(BaseModel):
    code: str = ""
    title: str
    status: Literal["passed", "warning", "failed", "info"]
    detail: str
    advice: str = ""


class StageOut(BaseModel):
    id: uuid.UUID
    round: int
    code: str
    name: str
    timing: Literal["before", "after"]
    status: Literal["waiting", "pending", "approved", "rejected", "withdrawn"]
    approver: str | None  # when one named person decides
    due_at: datetime | None
    escalated_at: datetime | None
    decided_by: str | None
    decided_at: datetime | None
    comment: str
    can_decide: bool


class StepOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    number: int
    at: datetime
    status: Literal["ok", "warning", "failed", "info"]
    title: str
    detail: str


class OperationOut(BaseModel):
    text: str
    action: Literal["set", "edit", "delete", "move"]
    place: str
    element: str


class Difference(BaseModel):
    what: Literal["added", "removed", "changed", "moved"]
    kind: str
    name: str
    device_group: str
    fields: list[str]


class FirewallResult(BaseModel):
    serial: str
    hostname: str
    connected: bool
    ok: bool | None = None  # None before the deployment
    detail: str = ""


class DeploymentOut(BaseModel):
    id: uuid.UUID
    number: int
    kind: Literal["deploy", "push", "rollback"]
    status: Literal[
        "preparing", "blocked", "ready", "released", "running", "succeeded", "incomplete", "failed", "discarded"
    ]
    reason: str
    summary: str | None
    plan_hash: str | None
    operations: list[OperationOut]
    # The rule as configuration text: before, as planned. And the facts that were read back.
    original: str | None
    proposed: str | None
    follows: str | None
    precedes: str | None
    before: dict[str, Any] | None
    planned: dict[str, Any] | None
    actual: dict[str, Any] | None
    checks: list[CheckResult]
    firewalls: list[FirewallResult]
    ours: list[Difference]
    others: list[Difference]
    prepared_by: str
    prepared_at: datetime
    released_by: str | None
    released_at: datetime | None
    started_at: datetime | None
    finished_at: datetime | None
    verified_at: datetime | None
    has_snapshot: bool
    snapshot_sha256: str | None
    steps: list[StepOut]
    can_release: bool

    @classmethod
    def of(cls, d: ChangeDeployment, change: ChangeRequest, me: Principal) -> "DeploymentOut":
        plan, comparison = d.plan or {}, d.comparison or {}
        second = me.user_id != d.prepared_by_id and (d.kind == "rollback" or me.user_id != change.requester_id)
        # Differences outside this change can name rules of other device groups.
        others = [] if me.limited else comparison.get("others", [])
        return cls(
            **{n: getattr(d, n) for n in (
                "id", "number", "kind", "status", "reason", "plan_hash", "actual", "prepared_at", "released_at",
                "started_at", "finished_at", "verified_at", "snapshot_sha256",
            )},
            summary=plan.get("summary"),
            operations=[
                OperationOut(text=o["text"], action=o["action"], place=o["xpath"].split("/device-group/", 1)[-1],
                    element=o["element"] or (f"{o['where']} {o['dst']}".strip() if o["action"] == "move" else ""))
                for o in plan.get("operations", [])
            ],
            original=_shown(plan.get("before_xml")), proposed=_shown(plan.get("after_xml")),
            follows=plan.get("follows"), precedes=plan.get("precedes"),
            before=plan.get("before"), planned=plan.get("after"),
            checks=[CheckResult(**c) for c in d.checks], firewalls=[FirewallResult(**f) for f in d.firewalls],
            ours=comparison.get("ours", []), others=others,
            prepared_by=d.prepared_by.display_name, released_by=d.released_by.display_name if d.released_by else None,
            has_snapshot=d.snapshot_sha256 is not None and not me.limited,
            steps=[StepOut.model_validate(s) for s in d.steps],
            can_release=d.status == "ready" and second and me.can("change:release") and me.works_in(change.scope_id),
        )  # fmt: skip


def _shown(xml: str | None) -> str | None:
    from defusedxml.ElementTree import fromstring

    return pretty(fromstring(xml)) if xml else None


class ChangeRow(BaseModel):
    id: uuid.UUID
    code: str
    status: ChangeStatus
    change_type: Kind
    emergency: bool
    priority: Priority
    application: str
    environment: Environment
    device_group: str
    summary: str
    requester: str
    waiting_for: str | None
    implementation_at: datetime
    expires_on: date | None
    ticket: str | None
    created_at: datetime
    submitted_at: datetime | None
    data_origin: Literal["live", "simulated", "demo"]

    @classmethod
    def values(cls, c: ChangeRequest, rule: str | None) -> dict[str, Any]:
        pending = [s.name for s in c.current_stages if s.status == "pending"]
        waiting = ", ".join(pending) or None
        if c.status == "approved":
            waiting = "Deployment"
        if any(d.status == "ready" for d in c.deployments):
            waiting = "Release by a second person"
        return {
            **{n: getattr(c, n) for n in cls.model_fields if hasattr(c, n)},
            "application": c.application.name, "device_group": c.scope.name, "requester": c.requester.display_name,
            "waiting_for": waiting, "summary": _summary(c, rule),
        }  # fmt: skip


def _summary(c: ChangeRequest, rule: str | None) -> str:
    if c.change_type in ("disable", "remove"):
        return f"{c.change_type.capitalize()} rule {rule or 'unknown'}"
    port = f"{(c.protocol or '').upper()} {c.ports}".strip()

    def short(values: list[str]) -> str:
        return ", ".join(values[:2]) + (f" and {len(values) - 2} more" if len(values) > 2 else "")

    text = f"{short(c.sources)} to {short(c.destinations)}, {port}"
    return f"{text} in rule {rule}" if c.change_type == "modify" else text


class ChangeOut(ChangeRow):
    application_id: uuid.UUID
    application_owner: ChangePerson
    requester_id: uuid.UUID
    sources: list[str]
    destinations: list[str]
    protocol: Literal["tcp", "udp", "icmp"] | None
    ports: str
    applications: list[str]
    source_zones: list[str]
    destination_zones: list[str]
    scope_id: uuid.UUID
    targets: list[str]
    rule_id: uuid.UUID | None
    rule_name: str | None
    made_rule_id: uuid.UUID | None
    business_justification: str
    implementation_plan: str
    rollback_plan: str
    round: int
    validation: list[CheckResult]
    stages: list[StageOut]
    deployments: list[DeploymentOut]
    revision: int
    # What the signed-in user may do now. The API checks each of them again.
    can: list[
        Literal["edit", "submit", "withdraw", "cancel", "comment", "escalate", "prepare", "push", "rollback", "recheck"]
    ]


def _allowed(c: ChangeRequest, me: Principal) -> list[str]:
    mine = c.requester_id == me.user_id and me.can("change:create")
    works = me.can("change:implement") and me.works_in(c.scope_id)
    busy = any(d.status in ("released", "running") for d in c.deployments)
    last = c.deployments[-1] if c.deployments else None
    rules = {
        "edit": mine and c.status in ("draft", "rejected"),
        "submit": mine and c.status in ("draft", "rejected"),
        "withdraw": mine and c.status in ("in_review", "approved") and not busy,
        "cancel": mine and c.status in ("draft", "rejected", "in_review", "approved", "failed") and not busy,
        "comment": me.can("change:create") or me.can("change:decide"),
        "escalate": (c.requester_id == me.user_id or works)
        and any(s.status == "pending" and not s.escalated_at for s in c.current_stages),
        "prepare": works and c.status in ("approved", "failed") and not busy,
        "push": works and c.status == "incomplete" and any(d.commit_started_at for d in c.deployments),
        "rollback": works and c.status in ("deployed", "incomplete")
        and any(d.kind == "deploy" and d.commit_started_at for d in c.deployments),
        "recheck": works and last is not None and last.status == "incomplete",
    }  # fmt: skip
    return [name for name, ok in rules.items() if ok]


def _rule_names(db: Db, rows: list[ChangeRequest]) -> dict[uuid.UUID, str]:
    from sqlalchemy import select

    ids = {c.rule_id for c in rows if c.rule_id}
    return {r.id: r.name for r in db.execute(select(PolicyRule.id, PolicyRule.name).where(PolicyRule.id.in_(ids)))}


def _out(db: Db, c: ChangeRequest, me: Principal) -> ChangeOut:
    name = _rule_names(db, [c]).get(c.rule_id) if c.rule_id else None
    values = ChangeRow.values(c, name)
    plain = {n: getattr(c, n) for n in ChangeOut.model_fields if hasattr(c, n) and n not in values}
    stages = [
        StageOut(
            **{n: getattr(s, n) for n in ("id", "round", "code", "name", "timing", "status", "due_at", "escalated_at",
                "decided_at", "comment")},
            approver=s.approver.display_name if s.approver else None,
            decided_by=s.decided_by.display_name if s.decided_by else None,
            can_decide=s.round == c.round and me.can("change:decide") and changes.may_decide(db, me, c, s),
        )
        for s in c.stages
    ]  # fmt: skip
    return ChangeOut.model_validate(
        plain | values | {
            "application_owner": ChangePerson.model_validate(c.application.owner), "rule_name": name, "stages": stages,
            "deployments": [DeploymentOut.of(d, c, me) for d in c.deployments], "can": _allowed(c, me),
        }
    )  # fmt: skip


# -- in


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ChangeIn(_In):
    change_type: Kind
    emergency: bool = False
    priority: Priority = "normal"
    application_id: uuid.UUID
    environment: Environment
    sources: Annotated[list[Item], Field(max_length=50)] = []
    destinations: Annotated[list[Item], Field(max_length=50)] = []
    protocol: Literal["tcp", "udp", "icmp"] | None = None
    ports: Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)] = ""
    applications: Annotated[list[Item], Field(max_length=20)] = []
    source_zones: Annotated[list[Item], Field(max_length=10)] = []
    destination_zones: Annotated[list[Item], Field(max_length=10)] = []
    scope_id: uuid.UUID
    targets: Annotated[list[Item], Field(max_length=100)] = []
    rule_id: uuid.UUID | None = None
    business_justification: LongText = ""
    implementation_at: AwareDatetime
    expires_on: date | None = None
    implementation_plan: LongText = ""
    rollback_plan: LongText = ""
    ticket: Annotated[str, StringConstraints(strip_whitespace=True, to_upper=True, pattern=r"^(CHG\d{4,12})?$")] = ""

    @field_validator("ports")
    @classmethod
    def _no_spaces(cls, value: str) -> str:
        return value.replace(" ", "")

    def fields(self) -> Fields:
        values: dict[str, Any] = self.model_dump() | {"ticket": self.ticket or None}
        return Fields(**values)


class SubmitIn(_In):
    comment: LongText = ""


class ReasonIn(_In):
    reason: Reason


class ChangeComment(_In):
    comment: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]


class StageDecision(_In):
    approve: bool
    comment: LongText = ""
    ticket: Annotated[str, StringConstraints(strip_whitespace=True, max_length=20)] | None = None


class PrepareIn(_In):
    kind: Literal["deploy", "push", "rollback"]
    reason: LongText = ""


class ReleaseIn(_In):
    plan_hash: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class ValidationOut(BaseModel):
    blocked: bool
    results: list[CheckResult]


class ChangeCount(BaseModel):
    count: int


class ChangeEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    at: datetime
    kind: str
    actor: str | None
    comment: str
    details: dict[str, Any]
    audit_seq: int | None


def filters(
    q: Annotated[str | None, Query(max_length=100)] = None,
    status: ChangeStatus | Literal["active"] | None = None,
    view: Literal["mine", "decide", "deploy"] | None = None,
    change_type: Kind | None = None,
    priority: Priority | None = None,
    environment: Environment | None = None,
    emergency: bool | None = None,
) -> changes.ChangeFilter:
    return changes.ChangeFilter((q or "").strip() or None, status, view, change_type, priority, environment, emergency)


Filters = Annotated[changes.ChangeFilter, Depends(filters)]


# -- requests


@router.get("/changes", summary="List change requests")
def list_changes(db: Db, me: CanView, params: Params, f: Filters) -> Page[ChangeRow]:
    rows, cursor = changes.list_changes(db, me, params, f)
    names = _rule_names(db, list(rows))
    items = [ChangeRow.model_validate(ChangeRow.values(c, names.get(c.rule_id))) for c in rows]
    return Page(items=items, next_cursor=cursor)


@router.get("/changes/count", summary="How many change requests match")
def count(db: Db, me: CanView, f: Filters) -> ChangeCount:
    return ChangeCount(count=changes.count_changes(db, me, f))


_COLUMNS = (
    "Request", "Status", "Type", "Emergency", "Priority", "Application", "Application Owner", "Environment",
    "Device Group", "Request Summary", "Business Justification", "Requester", "Submitted", "Approvals",
    "Implementation Date", "Expiry Date", "ServiceNow", "Deployment Status", "Prepared By", "Released By",
    "Verified", "Rollback Status", "Audit Reference", "Data",
)  # fmt: skip


@router.get("/changes/export", summary="Download change requests as Excel or CSV", response_class=Response)
def export(
    db: Db, me: Annotated[Principal, Depends(require("data:export"))], _: CanView, f: Filters,
    format: FileFormat = "xlsx",
) -> Response:  # fmt: skip
    check_size(changes.count_changes(db, me, f))
    rows = changes.export_changes(db, me, f)
    names = _rule_names(db, rows)
    table = []
    for c in rows:
        done = [d for d in c.deployments if d.kind != "rollback" and d.status not in ("discarded", "blocked")]
        back = [d for d in c.deployments if d.kind == "rollback" and d.status not in ("discarded", "blocked")]
        last = done[-1] if done else None
        table.append([
            c.code, c.status.replace("_", " "), c.change_type, c.emergency, c.priority, c.application.name,
            c.application.owner.display_name, c.environment, c.scope.name, 
            _summary(c, names.get(c.rule_id) if c.rule_id else None), c.business_justification, 
            c.requester.display_name, c.submitted_at,
            "\n".join(
                f"{s.name}: {s.status}"
                + (f" by {s.decided_by.display_name} on {s.decided_at:%Y-%m-%d %H:%M} UTC" if s.decided_by else "")
                for s in c.current_stages
            ),
            c.implementation_at, c.expires_on, c.ticket, last.status if last else None,
            last.prepared_by.display_name if last else None,
            last.released_by.display_name if last and last.released_by else None,
            last.verified_at if last else None, back[-1].status if back else None,
            f"change/{c.id}", c.data_origin,
        ])  # fmt: skip
    identity.record(db, me, "data.export", resource_type="change", details={"rows": len(rows)})
    db.commit()
    return download("change-requests", _COLUMNS, table, format)


@router.post("/changes/validate", summary="Check a request without saving it")
def validate(body: ChangeIn, db: Db, me: CanCreate, change_id: uuid.UUID | None = None) -> ValidationOut:
    results = changes.check(db, me, body.fields(), change_id)
    return ValidationOut(blocked=blocked(results), results=[CheckResult(**r) for r in results])


@router.post("/changes", summary="Create a draft", status_code=201)
def create(body: ChangeIn, db: Db, me: CanCreate) -> ChangeOut:
    return _out(db, changes.save(db, me, body.fields()), me)


@router.get("/changes/{change_id}", summary="One change request")
def get_change(change_id: uuid.UUID, db: Db, me: CanView) -> ChangeOut:
    return _out(db, changes.get_change(db, change_id, me), me)


@router.put("/changes/{change_id}", summary="Edit a draft or a rejected request (needs If-Match)")
def edit(change_id: uuid.UUID, body: ChangeIn, db: Db, me: CanCreate, version: Version) -> ChangeOut:
    return _out(db, changes.save(db, me, body.fields(), change_id, version), me)


@router.get("/changes/{change_id}/history", summary="Everything that happened to a request")
def history(change_id: uuid.UUID, db: Db, me: CanView, params: Params) -> Page[ChangeEventOut]:
    rows, cursor = changes.history(db, me, change_id, params)
    return Page(items=[ChangeEventOut.model_validate(e) for e in rows], next_cursor=cursor)


@router.post("/changes/{change_id}/submit", summary="Submit or resubmit a request (needs If-Match)")
def submit(change_id: uuid.UUID, body: SubmitIn, db: Db, me: CanCreate, version: Version) -> ChangeOut:
    return _out(db, changes.submit(db, me, change_id, version, body.comment), me)


@router.post("/changes/{change_id}/withdraw", summary="Take a request back to a draft (needs If-Match)")
def withdraw(change_id: uuid.UUID, body: ReasonIn, db: Db, me: CanCreate, version: Version) -> ChangeOut:
    return _out(db, changes.withdraw(db, me, change_id, version, body.reason), me)


@router.post("/changes/{change_id}/cancel", summary="Cancel a request for good (needs If-Match)")
def cancel(change_id: uuid.UUID, body: ReasonIn, db: Db, me: CanCreate, version: Version) -> ChangeOut:
    return _out(db, changes.cancel(db, me, change_id, version, body.reason), me)


@router.post("/changes/{change_id}/comments", summary="Comment on a request")
def add_comment(change_id: uuid.UUID, body: ChangeComment, db: Db, me: CanView) -> ChangeOut:
    return _out(db, changes.comment(db, me, change_id, body.comment), me)


@router.post("/changes/{change_id}/stages/{stage_id}/decision", summary="Approve or reject (needs If-Match)")
def decide(
    change_id: uuid.UUID, stage_id: uuid.UUID, body: StageDecision, db: Db, me: CanDecide, version: Version
) -> ChangeOut:
    change = changes.decide(
        db, me, change_id, stage_id, version, approve=body.approve, comment=body.comment, ticket=body.ticket
    )
    return _out(db, change, me)


@router.post("/changes/{change_id}/stages/{stage_id}/escalate", summary="Escalate a decision")
def escalate(change_id: uuid.UUID, stage_id: uuid.UUID, body: ReasonIn, db: Db, me: CanCreate) -> ChangeOut:
    return _out(db, changes.escalate(db, me, change_id, stage_id, body.reason), me)


# -- deployment


@router.post("/changes/{change_id}/deployments", summary="Prepare a deployment (needs If-Match)", status_code=202)
def prepare(
    change_id: uuid.UUID, body: PrepareIn, db: Db, me: CanPrepare, version: Version, enqueue: Enqueue
) -> ChangeOut:
    return _out(db, deployment.prepare(db, me, change_id, version, body.kind, enqueue, body.reason), me)


@router.post(
    "/changes/{change_id}/deployments/{deployment_id}/release",
    summary="Release a prepared deployment as the second person (needs If-Match)", status_code=202,
)  # fmt: skip
def release(
    change_id: uuid.UUID, deployment_id: uuid.UUID, body: ReleaseIn, db: Db, me: CanRelease, version: Version,
    enqueue: Enqueue,
) -> ChangeOut:  # fmt: skip
    return _out(db, deployment.release(db, me, change_id, deployment_id, version, body.plan_hash, enqueue), me)


@router.post(
    "/changes/{change_id}/deployments/{deployment_id}/discard", summary="Refuse a prepared deployment (needs If-Match)"
)
def discard(
    change_id: uuid.UUID, deployment_id: uuid.UUID, body: ReasonIn, db: Db, me: CanRelease, version: Version
) -> ChangeOut:
    return _out(db, deployment.discard(db, me, change_id, deployment_id, version, body.reason), me)


@router.post(
    "/changes/{change_id}/deployments/{deployment_id}/recheck",
    summary="Read the result again, without writing", status_code=202,
)  # fmt: skip
def recheck(change_id: uuid.UUID, deployment_id: uuid.UUID, db: Db, me: CanPrepare, enqueue: Enqueue) -> ChangeOut:
    return _out(db, deployment.ask_recheck(db, me, change_id, deployment_id, enqueue), me)


@router.get(
    "/changes/{change_id}/deployments/{deployment_id}/snapshot",
    summary="Download the configuration saved before the change", response_class=Response,
)  # fmt: skip
def snapshot(
    change_id: uuid.UUID, deployment_id: uuid.UUID, db: Db,
    me: Annotated[Principal, Depends(require("backup:download"))], _: CanView,
) -> Response:  # fmt: skip
    name, content = deployment.snapshot(db, me, change_id, deployment_id)
    return Response(
        content, media_type="application/xml", headers={"Content-Disposition": f'attachment; filename="{name}"'}
    )


# -- applications and stages


class ApplicationOut(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    owner: ChangePerson
    owner_active: bool
    is_active: bool
    revision: int

    @classmethod
    def of(cls, a: BusinessApplication) -> "ApplicationOut":
        return cls(
            id=a.id, name=a.name, description=a.description, owner=ChangePerson.model_validate(a.owner),
            owner_active=a.owner.is_active, is_active=a.is_active, revision=a.revision,
        )  # fmt: skip


class ApplicationIn(_In):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=100)]
    description: Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)] = ""
    owner_id: uuid.UUID
    is_active: bool = True


class StageSettingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    code: Literal["application_owner", "security", "network", "change_management"]
    name: str
    position: int
    enabled: bool
    group_id: str | None
    escalation_group_id: str | None
    due_hours: int
    emergency_due_hours: int
    emergency_timing: Literal["before", "after"]
    approvers: int | None = None  # how many active users can decide; None for the application owner
    revision: int

    @classmethod
    def of(cls, db: Db, s: StageSetting) -> "StageSettingOut":
        out = cls.model_validate(s)
        if s.code != "application_owner":
            people = identity.users_with_permission(db, "change:approve")
            out.approvers = sum(s.group_id is None or s.group_id in u.groups for u in people)
        return out


GroupId = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^([A-Za-z0-9-]{3,100})?$")]


class StageSettingIn(_In):
    enabled: bool
    group_id: GroupId | None = None
    escalation_group_id: GroupId | None = None
    due_hours: Annotated[int, Field(ge=1, le=720)]
    emergency_due_hours: Annotated[int, Field(ge=1, le=720)]
    emergency_timing: Literal["before", "after"]


@router.get("/applications", summary="Applications and their owners")
def list_applications(db: Db, _: CanView, active: bool = False) -> list[ApplicationOut]:
    return [ApplicationOut.of(a) for a in changes.list_applications(db, active=active)]


@router.get("/applications/owners", summary="Who can own an application")
def owners(db: Db, _: CanConfigure) -> list[ChangePerson]:
    return [ChangePerson.model_validate(u) for u in changes.possible_owners(db)]


@router.post("/applications", summary="Add an application", status_code=201)
def add_application(body: ApplicationIn, db: Db, me: CanConfigure) -> ApplicationOut:
    return ApplicationOut.of(changes.save_application(db, me, None, None, **body.model_dump()))


@router.put("/applications/{application_id}", summary="Edit an application (needs If-Match)")
def edit_application(
    application_id: uuid.UUID, body: ApplicationIn, db: Db, me: CanConfigure, version: Version
) -> ApplicationOut:
    return ApplicationOut.of(changes.save_application(db, me, application_id, version, **body.model_dump()))


@router.get("/change-stages", summary="Approval stages")
def list_stages(db: Db, _: CanView) -> list[StageSettingOut]:
    return [StageSettingOut.of(db, s) for s in changes.list_stages(db)]


@router.put("/change-stages/{code}", summary="Change an approval stage (needs If-Match)")
def edit_stage(code: str, body: StageSettingIn, db: Db, me: CanConfigure, version: Version) -> StageSettingOut:
    return StageSettingOut.of(db, changes.save_stage(db, me, code, version, body.model_dump()))
