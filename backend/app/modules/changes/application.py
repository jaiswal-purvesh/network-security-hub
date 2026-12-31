"""Change requests: submission, approval and history. Deployment is in deployment.py."""

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy import Select, and_, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.concurrency import check_version
from app.core.db import utcnow
from app.core.errors import Conflict, NotFound, PermissionDenied, Unprocessable
from app.core.pagination import PageParams, paginate
from app.modules.access import application as access
from app.modules.changes import validation
from app.modules.changes.domain import (
    ACTIVE,
    EDITABLE,
    STAGES,
    TICKET,
    approvals_complete,
    content_hash,
    fingerprint,
)
from app.modules.changes.infrastructure import (
    BusinessApplication,
    ChangeEvent,
    ChangeRequest,
    ChangeStage,
    StageSetting,
)
from app.modules.changes.validation import Fields
from app.modules.firewalls.infrastructure import Scope
from app.modules.identity import application as identity
from app.modules.identity.domain import Principal
from app.modules.identity.infrastructure import User
from app.modules.notifications import application as notifications
from app.modules.policies.infrastructure import PolicyRule

_DEFAULT_STAGES = (
    ("application_owner", "Application owner", "after"),
    ("security", "Information Security", "before"),
    ("network", "Network team", "before"),
    ("change_management", "Change management", "after"),
)
REVIEW_WITHIN = timedelta(days=2)  # what an emergency skipped


def seed(db: Session) -> None:
    for position, (code, name, timing) in enumerate(_DEFAULT_STAGES, start=1):
        row = {"code": code, "name": name, "position": position, "emergency_timing": timing}
        db.execute(insert(StageSetting).values(**row).on_conflict_do_nothing())


# -- history


def add_event(
    db: Session, change: ChangeRequest, kind: str, *, actor: str | None = None, comment: str = "",
    audit_seq: int | None = None, **details: Any,
) -> None:  # fmt: skip
    db.add(
        ChangeEvent(
            id=uuid.uuid4(), change=change, at=utcnow(), kind=kind, actor=actor, comment=comment, details=details,
            audit_seq=audit_seq,
        )
    )  # fmt: skip


def note(
    db: Session, principal: Principal, change: ChangeRequest, kind: str, comment: str = "", **details: Any
) -> None:
    """The same step in the history of the request and in the audit log, each pointing at the other."""
    seq = identity.record(
        db, principal, f"change.{kind}", resource_type="change", resource_id=change.id,
        details={"request": change.code, "round": change.round} | details | ({"comment": comment} if comment else {}),
    )  # fmt: skip
    add_event(db, change, kind, actor=principal.display_name, comment=comment, audit_seq=seq, **details)


def tell(
    db: Session, change: ChangeRequest, people: Iterable[uuid.UUID | None], title: str, body: str = "",
    severity: str = "info",
) -> None:  # fmt: skip
    """Only people who may open the request."""
    ids = {p for p in people if p}
    users = db.scalars(select(User).where(User.id.in_(ids), User.is_active)).unique()
    allowed = [u.id for u in users if may_open(db, u, change)]
    notifications.notify(
        db, allowed, title=title[:200], body=body[:300], severity=severity, link=f"/changes/{change.id}"
    )


def may_open(db: Session, user: User, change: ChangeRequest) -> bool:
    return user.id in (change.requester_id, change.application.owner_id) or access.works_in(db, user, change.scope_id)


# -- reading


@dataclass(frozen=True)
class ChangeFilter:
    q: str | None = None
    status: str | None = None
    view: str | None = None  # "mine", "decide", "deploy"
    change_type: str | None = None
    priority: str | None = None
    environment: str | None = None
    emergency: bool | None = None


def _filtered(db: Session, principal: Principal, f: ChangeFilter) -> Select[Any]:
    c = ChangeRequest
    # A draft is nobody's business until it is submitted.
    stmt = select(c).where(or_(c.status != "draft", c.requester_id == principal.user_id))
    if f.q:
        digits = f.q.upper().removeprefix("FCR-").lstrip("0")
        options = [
            c.ticket.icontains(f.q, autoescape=True),
            c.business_justification.icontains(f.q, autoescape=True),
            c.application_id.in_(
                select(BusinessApplication.id).where(BusinessApplication.name.icontains(f.q, autoescape=True))
            ),
            c.requester_id.in_(select(User.id).where(User.display_name.icontains(f.q, autoescape=True))),
            func.array_to_string(c.sources, " ").icontains(f.q, autoescape=True),
            func.array_to_string(c.destinations, " ").icontains(f.q, autoescape=True),
        ]
        if digits.isdigit() and len(digits) < 9:
            options.append(c.number == int(digits))
        stmt = stmt.where(or_(*options))
    if f.status == "active":
        stmt = stmt.where(c.status.in_((*ACTIVE, "draft", "rejected")))
    elif f.status:
        stmt = stmt.where(c.status == f.status)
    for name in ("change_type", "priority", "environment", "emergency"):
        if (value := getattr(f, name)) is not None:
            stmt = stmt.where(getattr(c, name) == value)
    if f.view == "mine":
        stmt = stmt.where(c.requester_id == principal.user_id)
    elif f.view == "decide":
        stmt = stmt.where(c.id.in_(select(ChangeStage.change_id).where(_mine_to_decide(principal))))
        stmt = stmt.where(c.requester_id != principal.user_id)
    elif f.view == "deploy":
        stmt = stmt.where(c.status.in_(("approved", "deploying", "incomplete", "rolling_back")))
    return stmt


def _mine_to_decide(principal: Principal) -> Any:
    s = ChangeStage
    groups = sorted(principal.groups)
    options = [s.approver_id == principal.user_id]
    if principal.can("change:approve"):
        options.append(
            and_(
                s.approver_id.is_(None),
                or_(
                    s.group_id.is_(None),
                    s.group_id.in_(groups),
                    and_(s.escalated_at.is_not(None), s.escalation_group_id.in_(groups)),
                ),
            )
        )
        options.append(and_(s.escalated_at.is_not(None), s.escalation_group_id.in_(groups)))
    return and_(s.status == "pending", or_(*options))


def list_changes(db: Session, principal: Principal, params: PageParams, f: ChangeFilter) -> Any:
    return paginate(db, _filtered(db, principal, f), params, ChangeRequest.created_at, ChangeRequest.id)


def count_changes(db: Session, principal: Principal, f: ChangeFilter) -> int:
    return db.scalar(select(func.count()).select_from(_filtered(db, principal, f).subquery())) or 0


def export_changes(db: Session, principal: Principal, f: ChangeFilter) -> list[ChangeRequest]:
    stmt = _filtered(db, principal, f).order_by(ChangeRequest.created_at.desc(), ChangeRequest.id)
    return list(db.scalars(stmt).unique())


def get_change(
    db: Session, change_id: uuid.UUID, principal: Principal | None = None, *, lock: bool = False
) -> ChangeRequest:
    stmt = select(ChangeRequest).where(ChangeRequest.id == change_id)
    if lock:
        stmt = stmt.with_for_update(of=ChangeRequest).execution_options(populate_existing=True)
    row = db.scalars(stmt).unique().one_or_none()
    if row is None or (principal and row.status == "draft" and row.requester_id != principal.user_id):
        raise NotFound("This change request does not exist.")
    return row


def fresh(db: Session, change_id: uuid.UUID) -> ChangeRequest:
    """As it is after a commit, with the people that were only set by their id."""
    db.expire_all()
    return get_change(db, change_id)


def history(db: Session, principal: Principal, change_id: uuid.UUID, params: PageParams) -> Any:
    get_change(db, change_id, principal)
    stmt = select(ChangeEvent).where(ChangeEvent.change_id == change_id)
    return paginate(db, stmt, params, ChangeEvent.at, ChangeEvent.id)


# -- the request


def _parts(db: Session, principal: Principal, f: Fields) -> tuple[Scope, PolicyRule | None, BusinessApplication]:
    """Everything the form points at. A hidden device group or rule looks like one that does not exist."""
    scope = db.scalar(select(Scope).where(Scope.id == f.scope_id))
    if scope is None:
        raise Unprocessable("This device group does not exist.")
    identity.needs_scope(principal, scope.id)
    application = db.get(BusinessApplication, f.application_id)
    if application is None:
        raise Unprocessable("This application does not exist.")
    if f.change_type == "add":
        if f.rule_id:
            raise Unprocessable("A new rule cannot point at an existing one.")
        return scope, None, application
    if not f.rule_id:
        raise Unprocessable("Choose the rule to change.")
    if f.targets:
        raise Unprocessable("The firewalls of an existing rule cannot be changed here.")
    rule = db.scalar(select(PolicyRule).where(PolicyRule.id == f.rule_id))
    if rule is None or rule.scope_id != scope.id:
        raise Unprocessable("This rule does not exist in the device group.")
    return scope, rule, application


def check(db: Session, principal: Principal, f: Fields, change_id: uuid.UUID | None = None) -> list[dict[str, str]]:
    """The validation without saving anything."""
    scope, rule, application = _parts(db, principal, f)
    return validation.validate(db, principal, f, scope, rule, application, change_id=change_id)


def save(
    db: Session, principal: Principal, f: Fields, change_id: uuid.UUID | None = None, expected: int | None = None
) -> ChangeRequest:
    scope, _, _ = _parts(db, principal, f)
    if change_id is None:
        change = ChangeRequest(id=uuid.uuid4(), requester_id=principal.user_id, status="draft", revision=0)
        kind = "created"
    else:
        change = _own(db, principal, change_id, expected)
        if change.status not in EDITABLE:
            raise Conflict("Only a draft or a rejected request can be edited. Withdraw it first.", code="not_editable")
        kind = "edited"
    if f.change_type in ("disable", "remove"):
        f.sources, f.destinations, f.applications, f.source_zones, f.destination_zones = [], [], [], [], []
        f.protocol, f.ports = None, ""
    for name, value in vars(f).items():
        setattr(change, name, value)
    change.data_origin = scope.data_origin
    change.rule_fingerprint = None
    change.revision += 1
    db.add(change)
    db.flush()
    db.refresh(change)
    note(db, principal, change, kind)
    db.commit()
    return fresh(db, change.id)


def _own(db: Session, principal: Principal, change_id: uuid.UUID, expected: int | None) -> ChangeRequest:
    change = get_change(db, change_id, principal, lock=True)
    if change.requester_id != principal.user_id:
        raise PermissionDenied("Only the requester can do this.", code="not_requester")
    if expected is not None:
        check_version(change.revision, expected)
    return change


def fields_of(change: ChangeRequest) -> Fields:
    return Fields(**{n: getattr(change, n) for n in Fields.__dataclass_fields__})


def submit(db: Session, principal: Principal, change_id: uuid.UUID, expected: int, comment: str = "") -> ChangeRequest:
    """The first submission and every later one. Approvals of an earlier round do not count again."""
    change = _own(db, principal, change_id, expected)
    if change.status not in EDITABLE:
        raise Conflict("This request was submitted already.", code="wrong_status")
    f = fields_of(change)
    scope, rule, application = _parts(db, principal, f)
    results = validation.validate(db, principal, f, scope, rule, application, change_id=change.id)
    change.validation = results
    if validation.blocked(results):
        db.commit()
        db.refresh(change)
        problems = " ".join(r["detail"] for r in results if r["status"] == "failed")
        raise Unprocessable(f"The validation found problems. {problems}"[:1000], code="validation_blocked")
    change.rule_fingerprint = fingerprint(rule) if rule is not None else None
    change.round += 1
    change.status, change.submitted_at = "in_review", utcnow()
    change.revision += 1
    _make_stages(db, change)
    db.flush()
    db.expire(change, ["stages"])
    note(
        db, principal, change, "submitted" if change.round == 1 else "resubmitted", comment, emergency=change.emergency
    )
    _next_stage(db, change)
    db.commit()
    return fresh(db, change.id)


def _make_stages(db: Session, change: ChangeRequest) -> None:
    rows = db.scalars(select(StageSetting).where(StageSetting.enabled).order_by(StageSetting.position))
    stages = []
    for s in rows:
        owner = s.code == "application_owner"
        stages.append(
            ChangeStage(
                id=uuid.uuid4(), change_id=change.id, round=change.round, code=s.code, name=s.name,
                position=s.position, timing=s.emergency_timing if change.emergency else "before",
                approver_id=change.application.owner_id if owner else None, group_id=None if owner else s.group_id,
                escalation_group_id=s.escalation_group_id, status="waiting",
                hours=s.emergency_due_hours if change.emergency else s.due_hours,
            )
        )  # fmt: skip
    if sum(s.timing == "before" for s in stages) < 2:
        raise Conflict("Fewer than two approval stages are set up. Ask a platform administrator.", code="stages")
    db.add_all(stages)


def deciders(db: Session, change: ChangeRequest, stage: ChangeStage) -> list[User]:
    """The active users who can take this decision now."""
    done = {s.decided_by_id for s in change.current_stages if s.decided_by_id}
    escalation = stage.escalation_group_id if stage.escalated_at else None
    if stage.approver_id:
        people = [stage.approver] if stage.approver and stage.approver.is_active else []
        if escalation:
            people += [u for u in identity.users_with_permission(db, "change:approve") if escalation in u.groups]
    else:
        people = [
            u
            for u in identity.users_with_permission(db, "change:approve")
            if stage.group_id is None or stage.group_id in u.groups or (escalation and escalation in u.groups)
        ]
    return [u for u in people if u.id != change.requester_id and u.id not in done and may_open(db, u, change)]


def _next_stage(db: Session, change: ChangeRequest) -> None:
    """Open the next stage, or finish the approval."""
    for stage in change.current_stages:
        if stage.timing != "before" or stage.status == "approved":
            continue
        if stage.status == "waiting":
            _open(db, change, stage, timedelta(hours=stage.hours))
        return
    if reason := approvals_complete(change, change.stages):
        raise Conflict(reason, code="not_approved")
    change.status = "approved"
    add_event(db, change, "approved_all")
    engineers = [u.id for u in identity.users_with_permission(db, "change:implement")]
    tell(db, change, [change.requester_id], f"{change.code} is approved", "It can be deployed at the planned time.")
    tell(db, change, engineers, f"{change.code} is ready to deploy", f"{change.application.name}, {change.scope.name}")


def _open(db: Session, change: ChangeRequest, stage: ChangeStage, within: timedelta) -> None:
    stage.status, stage.due_at = "pending", utcnow() + within
    db.flush()
    people = deciders(db, change, stage)
    urgent = "Emergency: " if change.emergency else ""
    tell(
        db, change, [u.id for u in people], f"{urgent}{change.code} needs your decision",
        f"{stage.name}. {change.application.name}, asked by {change.requester.display_name}.",
        "critical" if change.emergency else "info",
    )  # fmt: skip
    if not people:
        add_event(db, change, "nobody_can_decide", stage=stage.name)
        tell(db, change, identity.admin_ids(db), f"Nobody can decide on {change.code}",
            f"The stage {stage.name} has no approver who is active and independent.", "critical")  # fmt: skip


def open_reviews(db: Session, change: ChangeRequest) -> None:
    """After an emergency deployment: the stages that were left out. They can be decided in any order."""
    for stage in change.current_stages:
        if stage.timing == "after" and stage.status == "waiting":
            _open(db, change, stage, REVIEW_WITHIN)


def may_decide(db: Session, principal: Principal, change: ChangeRequest, stage: ChangeStage) -> bool:
    return stage.status == "pending" and principal.user_id in {u.id for u in deciders(db, change, stage)}


def decide(
    db: Session, principal: Principal, change_id: uuid.UUID, stage_id: uuid.UUID, expected: int,
    *, approve: bool, comment: str, ticket: str | None = None,
) -> ChangeRequest:  # fmt: skip
    change = get_change(db, change_id, principal, lock=True)
    check_version(change.revision, expected)
    stage = next((s for s in change.current_stages if s.id == stage_id), None)
    if stage is None:
        raise NotFound("This approval does not exist.")
    if stage.status != "pending":
        raise Conflict("This stage is not waiting for a decision.", code="wrong_status")
    if principal.user_id == change.requester_id:
        identity.record(
            db, principal, "change.decide", outcome="denied", resource_type="change", resource_id=change.id,
            details={"request": change.code, "stage": stage.name, "reason": "own request"},
        )  # fmt: skip
        db.commit()
        raise PermissionDenied("You cannot decide on your own request.", code="own_request")
    if not may_decide(db, principal, change, stage):
        decided = principal.user_id in {s.decided_by_id for s in change.current_stages}
        text = "You already decided on another stage of this request." if decided else "This decision is not yours."
        raise PermissionDenied(text, code="not_approver")
    if not approve and not comment:
        raise Unprocessable("Say why you reject the request.")
    if stage.code == "change_management" and approve:
        given = (ticket or change.ticket or "").strip().upper()
        if not TICKET.match(given):
            raise Unprocessable("Enter the ServiceNow change number, such as CHG0040112.", code="ticket_needed")
        change.ticket = given
    review = stage.timing == "after"
    stage.status = "approved" if approve else "rejected"
    stage.decided_by_id, stage.decided_at, stage.comment = principal.user_id, utcnow(), comment
    stage.content_hash = content_hash(change)
    change.revision += 1
    db.flush()
    note(db, principal, change, stage.status, comment, stage=stage.name, content=stage.content_hash[:16],
        ticket=change.ticket if stage.code == "change_management" else None)  # fmt: skip
    if approve and review:
        tell(db, change, [change.requester_id], f"{stage.name} confirmed the emergency change {change.code}")
    elif approve:
        _next_stage(db, change)
    elif review:
        # The change is already on the firewalls. A person has to decide what happens to it.
        engineers = [u.id for u in identity.users_with_permission(db, "change:implement")]
        tell(db, change, [change.requester_id, *engineers], f"{stage.name} rejects the emergency change {change.code}",
            f"It is still on the firewalls. Decide about a rollback. {comment}", "critical")  # fmt: skip
    else:
        change.status = "rejected"
        tell(db, change, [change.requester_id], f"{change.code} was rejected by {stage.name}", comment, "warning")
    db.commit()
    return fresh(db, change.id)


def comment(db: Session, principal: Principal, change_id: uuid.UUID, text: str) -> ChangeRequest:
    change = get_change(db, change_id, principal, lock=True)
    note(db, principal, change, "comment", text)
    involved = {change.requester_id, *(s.decided_by_id for s in change.current_stages)} - {principal.user_id}
    tell(db, change, involved, f"{principal.display_name} commented on {change.code}", text)
    db.commit()
    return change


def withdraw(db: Session, principal: Principal, change_id: uuid.UUID, expected: int, reason: str) -> ChangeRequest:
    """Back to a draft, before anything was deployed. The decisions so far stay in the history."""
    change = _own(db, principal, change_id, expected)
    if change.status not in ("in_review", "approved"):
        raise Conflict("Only a request in review or approved can be withdrawn.", code="wrong_status")
    _stop(db, change)
    change.status = "draft"
    return _done(db, principal, change, "withdrawn", reason)


def cancel(db: Session, principal: Principal, change_id: uuid.UUID, expected: int, reason: str) -> ChangeRequest:
    change = _own(db, principal, change_id, expected)
    if change.status not in (*EDITABLE, "in_review", "approved", "failed"):
        raise Conflict("This request can no longer be cancelled.", code="wrong_status")
    _stop(db, change)
    change.status = "cancelled"
    return _done(db, principal, change, "cancelled", reason)


def _stop(db: Session, change: ChangeRequest) -> None:
    if any(d.status in ("released", "running") for d in change.deployments):
        raise Conflict("The deployment is already running.", code="deployment_active")
    for d in change.deployments:
        if d.status in ("preparing", "ready"):
            d.status, d.reason, d.finished_at = "discarded", "The request was taken back.", utcnow()
    for s in change.current_stages:
        if s.status in ("waiting", "pending"):
            s.status = "withdrawn"
    db.flush()


def _done(db: Session, principal: Principal, change: ChangeRequest, kind: str, text: str) -> ChangeRequest:
    change.revision += 1
    note(db, principal, change, kind, text)
    db.commit()
    return fresh(db, change.id)


# -- escalation


def escalate(
    db: Session, principal: Principal, change_id: uuid.UUID, stage_id: uuid.UUID, reason: str
) -> ChangeRequest:
    change = get_change(db, change_id, principal, lock=True)
    stage = next((s for s in change.current_stages if s.id == stage_id and s.status == "pending"), None)
    if stage is None:
        raise Conflict("This stage is not waiting for a decision.", code="wrong_status")
    if stage.escalated_at:
        raise Conflict("This stage was escalated already.", code="escalated")
    if principal.user_id != change.requester_id and not principal.can("change:implement"):
        raise PermissionDenied("Only the requester or an engineer can escalate.")
    note(db, principal, change, "escalated", reason, stage=stage.name)
    _escalated(db, change, stage, reason)
    db.commit()
    return fresh(db, change.id)


def _escalated(db: Session, change: ChangeRequest, stage: ChangeStage, reason: str) -> None:
    stage.escalated_at = utcnow()
    db.flush()
    people = [u.id for u in deciders(db, change, stage)]
    tell(db, change, people, f"Escalated: {change.code} waits for {stage.name}", reason, "critical")


def escalate_overdue(db: Session) -> int:
    """Runs on a schedule."""
    s = ChangeStage
    ids = db.scalars(
        select(s.change_id).where(s.status == "pending", s.due_at < utcnow(), s.escalated_at.is_(None)).distinct()
    ).all()
    for change_id in ids:
        change = get_change(db, change_id, lock=True)
        for stage in change.current_stages:
            if stage.status == "pending" and stage.due_at and stage.due_at < utcnow() and not stage.escalated_at:
                add_event(db, change, "escalated", stage=stage.name, overdue=True)
                _escalated(db, change, stage, "The decision is overdue.")
        db.commit()
    return len(ids)


# -- applications and stages


def list_applications(db: Session, *, active: bool = False) -> list[BusinessApplication]:
    a = BusinessApplication
    stmt = select(a).order_by(func.lower(a.name))
    return list(db.scalars(stmt.where(a.is_active) if active else stmt).unique())


def possible_owners(db: Session) -> list[User]:
    return identity.users_with_permission(db, "change:decide")


def save_application(
    db: Session, principal: Principal, application_id: uuid.UUID | None, expected: int | None,
    *, name: str, description: str, owner_id: uuid.UUID, is_active: bool = True,
) -> BusinessApplication:  # fmt: skip
    owner = next((u for u in possible_owners(db) if u.id == owner_id), None)
    if owner is None:
        raise Unprocessable("This user cannot be an application owner. The user needs a role in the Hub.")
    if application_id is None:
        row, before = BusinessApplication(id=uuid.uuid4(), revision=0), None
        db.add(row)
    else:
        found = db.scalar(
            select(BusinessApplication)
            .where(BusinessApplication.id == application_id)
            .with_for_update(of=BusinessApplication)
        )
        if found is None:
            raise NotFound("This application does not exist.")
        row = found
        check_version(row.revision, expected or 0)
        before = {"name": row.name, "owner": row.owner.email, "active": row.is_active}
    row.name, row.description, row.owner_id, row.is_active = name, description, owner_id, is_active
    row.revision += 1
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise Conflict("An application with this name exists already.", code="name_taken") from exc
    identity.record(
        db, principal, "application.update" if before else "application.create", resource_type="application",
        resource_id=row.id,
        details={"before": before, "after": {"name": name, "owner": owner.email, "active": is_active}},
    )  # fmt: skip
    db.commit()
    db.refresh(row)
    return row


def list_stages(db: Session) -> list[StageSetting]:
    return list(db.scalars(select(StageSetting).order_by(StageSetting.position)))


def save_stage(db: Session, principal: Principal, code: str, expected: int, values: dict[str, Any]) -> StageSetting:
    """For requests submitted from now on. Requests in review keep the stages they started with."""
    rows = {s.code: s for s in db.scalars(select(StageSetting).with_for_update())}
    row = rows.get(code)
    if row is None or code not in STAGES:
        raise NotFound("This stage does not exist.")
    check_version(row.revision, expected)
    before = {n: getattr(row, n) for n in values}
    for name, value in values.items():
        if name.endswith("group_id"):
            value = (value or "").strip().lower() or None
        setattr(row, name, value)
    enabled: Sequence[StageSetting] = [s for s in rows.values() if s.enabled]
    if len(enabled) < 2 or sum(s.emergency_timing == "before" for s in enabled) < 2:
        db.rollback()
        raise Unprocessable("At least two stages have to decide before a deployment, for an emergency as well.")
    if code == "application_owner" and row.group_id:
        db.rollback()
        raise Unprocessable("The owner of the application decides here, so this stage takes no group.")
    row.revision += 1
    identity.record(
        db, principal, "change_stage.update", resource_type="change_stage", resource_id=code,
        details={"before": before, "after": {n: getattr(row, n) for n in values}},
    )  # fmt: skip
    db.commit()
    db.refresh(row)
    return row


# -- after a synchronisation


def link_rules(db: Session, integration_id: uuid.UUID) -> int:
    """Give a rule that a change made its owner, justification and expiry date, once the Hub knows the rule."""
    c = ChangeRequest
    waiting = db.scalars(
        select(c)
        .join(Scope, Scope.id == c.scope_id)
        .where(Scope.integration_id == integration_id, c.status.in_(("deployed", "incomplete")))
        .where(c.change_type.in_(("add", "modify")), c.made_rule_id.is_(None))
    ).unique()
    count = 0
    for change in waiting:
        plan = next((d.plan for d in reversed(change.deployments) if d.plan and d.kind == "deploy"), None)
        rule = plan and db.scalar(
            select(PolicyRule).where(
                PolicyRule.scope_id == change.scope_id, PolicyRule.name == plan["rule"],
                PolicyRule.rulebase == plan["rulebase"], PolicyRule.kind == "security", PolicyRule.removed_at.is_(None),
            )
        )  # fmt: skip
        if not rule:
            continue
        change.made_rule_id = rule.id
        db.execute(
            update(PolicyRule)
            .where(PolicyRule.id == rule.id)
            .values(
                owner=change.application.owner.display_name, application_name=change.application.name,
                expires_on=change.expires_on, business_justification=change.business_justification,
                revision=PolicyRule.revision + 1,
            )
        )  # fmt: skip
        count += 1
    db.commit()
    return count
