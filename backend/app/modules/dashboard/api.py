"""Dashboard summary. Every number is counted from the database; absent data is null, never zero."""

from datetime import datetime, timedelta

from fastapi import APIRouter
from pydantic import BaseModel

from app.core.db import utcnow
from app.core.pagination import PageParams
from app.modules.audit import application as audit
from app.modules.audit.api import AuditOut
from app.modules.firewalls import application as firewalls
from app.modules.firewalls.api import SummaryOut
from app.modules.identity import application as identity
from app.modules.identity.dependencies import Config, Db, SignedIn
from app.modules.integrations import application as integrations
from app.modules.jobs import application as jobs
from app.modules.jobs.api import JobOut
from app.modules.notifications import application as notifications

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


class UserSummary(BaseModel):
    total: int
    active: int
    signed_in: int


class DashboardOut(BaseModel):
    generated_at: datetime
    unread_notifications: int
    # Each block is null when the user may not see that data.
    firewalls: SummaryOut | None
    integrations: dict[str, int] | None
    users: UserSummary | None
    audit_events_24h: int | None
    recent_activity: list[AuditOut] | None
    recent_jobs: list[JobOut] | None


@router.get("/summary", summary="What the dashboard shows")
def summary(db: Db, principal: SignedIn, settings: Config) -> DashboardOut:
    out = DashboardOut(
        generated_at=utcnow(),
        unread_notifications=notifications.unread_count(db, principal.user_id),
        firewalls=None, integrations=None, users=None, audit_events_24h=None, recent_activity=None, recent_jobs=None,
    )  # fmt: skip
    if principal.can("firewall:view"):
        out.firewalls = SummaryOut.model_validate(firewalls.summary(db))
    if principal.can("integration:view"):
        counts = integrations.status_counts(db)
        out.integrations = {s: counts.get(s, 0) for s in ("connected", "not_connected", "error", "disabled")}
    if principal.can("user:view"):
        total, active = identity.count_users(db)
        out.users = UserSummary(total=total, active=active, signed_in=identity.active_session_count(db, settings))
    if principal.can("audit:view"):
        out.audit_events_24h = audit.count_since(db, utcnow() - timedelta(hours=24))
        rows, _ = audit.search(db, PageParams(limit=8), action=None, outcome=None, q=None)
        out.recent_activity = [AuditOut.model_validate(r) for r in rows]
    if principal.can("job:view"):
        job_rows, _ = jobs.list_jobs(db, PageParams(limit=5), status=None)
        out.recent_jobs = [JobOut.of(j) for j in job_rows]
    return out
