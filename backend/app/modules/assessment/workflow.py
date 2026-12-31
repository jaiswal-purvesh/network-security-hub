"""What people do with a finding. Every step leaves an entry in its history and in the audit log."""

import uuid
from datetime import date, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.concurrency import check_version
from app.core.db import utcnow
from app.core.errors import Conflict, PermissionDenied, Unprocessable
from app.modules.access import application as access
from app.modules.assessment.application import add_event, get_finding
from app.modules.assessment.infrastructure import Finding
from app.modules.identity import application as identity
from app.modules.identity.domain import Principal
from app.modules.identity.infrastructure import User
from app.modules.notifications import application as notifications

LONGEST_EXCEPTION = timedelta(days=365)
_WORKING = ("open", "under_review", "remediation_requested")


def _mine(db: Session, principal: Principal, finding_id: uuid.UUID) -> Finding:
    f = get_finding(db, finding_id, lock=True)
    identity.needs_scope(principal, f.rule.scope_id)
    return f


def _start(db: Session, principal: Principal, finding_id: uuid.UUID, expected: int) -> Finding:
    f = _mine(db, principal, finding_id)
    check_version(f.revision, expected)
    return f


def _finish(db: Session, principal: Principal, f: Finding, kind: str, comment: str = "", **details: Any) -> Finding:
    if kind != "comment":  # a comment overwrites nothing, so it must not get in the way of another step
        f.revision += 1
    add_event(db, f, kind, actor=principal.display_name, comment=comment, **details)
    identity.record(
        db, principal, f"finding.{kind}", resource_type="finding", resource_id=f.id,
        details={"finding": f.code, "rule": f.rule.name} | details | ({"comment": comment} if comment else {}),
    )  # fmt: skip
    db.commit()
    db.refresh(f)
    return f


def _tell(db: Session, principal: Principal, people: set[uuid.UUID | None], f: Finding, title: str, body: str) -> None:
    # Nobody hears about a rule of a device group that is not theirs.
    users = db.scalars(select(User).where(User.id.in_({p for p in people if p and p != principal.user_id})))
    others = [u.id for u in users if access.works_in(db, u, f.rule.scope_id)]
    notifications.notify(db, others, title=title, body=body[:300], link=f"/rule-analysis/findings/{f.id}")


def assignees(db: Session) -> list[User]:
    return identity.users_with_permission(db, "finding:manage")


def assign(
    db: Session, principal: Principal, finding_id: uuid.UUID, expected: int, user_id: uuid.UUID | None
) -> Finding:
    f = _start(db, principal, finding_id, expected)
    person = next((u for u in assignees(db) if u.id == user_id), None)
    if user_id and person is None:
        raise Unprocessable("This user cannot work on findings.")
    if person and not access.works_in(db, person, f.rule.scope_id):
        raise Unprocessable("This user has no access to the device group of this rule.")
    before = f.assignee.display_name if f.assignee else None
    f.assignee_id = user_id
    _tell(db, principal, {user_id}, f, f"{f.code} was assigned to you", f"{f.rule.name}: {f.reason}")
    return _finish(db, principal, f, "assigned", before=before, after=person.display_name if person else None)


def comment(db: Session, principal: Principal, finding_id: uuid.UUID, text: str) -> Finding:
    # Without a version: two people may comment at the same time.
    f = _mine(db, principal, finding_id)
    _tell(db, principal, {f.assignee_id}, f, f"{principal.display_name} commented on {f.code}", text)
    return _finish(db, principal, f, "comment", text)


def set_status(
    db: Session, principal: Principal, finding_id: uuid.UUID, expected: int, status: str,
    *, text: str, ticket: str | None = None, due_on: date | None = None,
) -> Finding:  # fmt: skip
    """Between open, under review and remediation requested. Also takes back an exception."""
    f = _start(db, principal, finding_id, expected)
    if f.status not in (*_WORKING, "accepted", "exception_requested"):
        raise Conflict("This finding is no longer detected. Validate and close it.", code="not_detected")
    if f.status == status:
        raise Conflict("The finding already has this status.", code="same_status")
    if f.status in ("accepted", "exception_requested") and not text:
        raise Unprocessable("Say why the exception ends.")
    details: dict[str, Any] = {"before": f.status, "after": status}
    if status == "remediation_requested":
        if not text:
            raise Unprocessable("Describe what has to change on the firewall.")
        if due_on and due_on < utcnow().date():
            raise Unprocessable("The due date is in the past.")
        f.ticket, f.due_on = ticket, due_on
        details |= {"ticket": ticket, "due_on": due_on.isoformat() if due_on else None}
        _tell(db, principal, {f.assignee_id}, f, f"Remediation requested: {f.code}", f"{f.rule.name}: {text}")
    if f.status == "accepted":
        f.exception_approved_by = None
    f.status = status
    return _finish(db, principal, f, "status", text, **details)


def request_exception(
    db: Session, principal: Principal, finding_id: uuid.UUID, expected: int, *, reason: str, until: date
) -> Finding:
    f = _start(db, principal, finding_id, expected)
    if f.status not in _WORKING:
        raise Conflict("An exception is only possible for an open finding.", code="not_open")
    today = utcnow().date()
    if not today < until <= today + LONGEST_EXCEPTION:
        raise Unprocessable("The end date must be in the future, and at most 365 days away.")
    f.exception_reason, f.exception_until = reason, until
    f.exception_requested_by, f.exception_approved_by = principal.user_id, None
    f.status = "exception_requested"
    approvers: set[uuid.UUID | None] = {u.id for u in identity.users_with_permission(db, "exception:approve")}
    _tell(db, principal, approvers, f, f"Risk exception to decide: {f.code}", f"{f.rule.name}: {reason}")
    return _finish(db, principal, f, "exception_requested", reason, until=until.isoformat())


def decide_exception(
    db: Session, principal: Principal, finding_id: uuid.UUID, expected: int, *, approve: bool, text: str
) -> Finding:
    f = _start(db, principal, finding_id, expected)
    if f.status != "exception_requested" or f.exception_until is None:
        raise Conflict("There is no exception to decide.", code="nothing_to_decide")
    if f.exception_requested_by == principal.user_id:
        raise PermissionDenied("Someone other than the requester has to decide.")
    if not approve and not text:
        raise Unprocessable("Say why the exception is refused.")
    if approve and f.exception_until <= utcnow().date():
        raise Conflict("The requested end date has passed. Refuse it and ask for a new one.", code="too_late")
    f.status = "accepted" if approve else "open"
    f.exception_approved_by = principal.user_id if approve else None
    word = "approved" if approve else "refused"
    _tell(
        db, principal, {f.exception_requested_by, f.assignee_id}, f, f"Exception {word}: {f.code}", text or f.rule.name
    )
    return _finish(db, principal, f, f"exception_{word}", text, until=f.exception_until.isoformat())


def close(db: Session, principal: Principal, finding_id: uuid.UUID, expected: int, text: str) -> Finding:
    """The last step: a person confirms what the assessment saw."""
    f = _start(db, principal, finding_id, expected)
    if f.detected or f.status != "fixed":
        raise Conflict(
            "The latest assessment still finds this problem. Fix the rule, or ask for an exception.",
            code="still_detected",
        )
    f.status = "closed"
    return _finish(db, principal, f, "closed", text)
