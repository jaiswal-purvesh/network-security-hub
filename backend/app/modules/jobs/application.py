"""Background jobs. The row in sync_jobs is the truth; the queue only carries its id."""

import uuid
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import structlog
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.core.errors import Conflict, NotFound, ServiceUnavailable
from app.core.pagination import PageParams, paginate
from app.core.vault import VaultError
from app.modules.audit import application as audit
from app.modules.firewalls import application as firewalls
from app.modules.identity import application as identity
from app.modules.identity.domain import Principal
from app.modules.integrations import application as integrations
from app.modules.jobs.domain import FINISHED
from app.modules.jobs.infrastructure import SyncJob
from app.modules.notifications import application as notifications
from app.modules.settings import application as settings
from connectors.contracts import ConnectorError

log = structlog.get_logger(__name__)
Enqueue = Callable[[uuid.UUID], None]
_STUCK_AFTER = timedelta(hours=1)


def start(
    db: Session,
    job_type: str,
    enqueue: Enqueue,
    *,
    principal: Principal | None = None,
    integration_id: uuid.UUID | None = None,
) -> SyncJob:
    _fail_stuck(db)
    job = SyncJob(
        id=uuid.uuid4(), job_type=job_type, status="queued", integration_id=integration_id,
        trigger="manual" if principal else "schedule",
        requested_by=principal.user_id if principal else None,
    )  # fmt: skip
    db.add(job)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise Conflict("This job is already waiting or running.", code="job_active") from exc
    if principal:
        identity.record(
            db,
            principal,
            "job.start",
            resource_type="job",
            resource_id=job.id,
            details={"type": job_type, "integration_id": str(integration_id) if integration_id else None},
        )
    # Commit before queueing, so the worker can always find the row.
    db.commit()
    try:
        enqueue(job.id)
    except Exception as exc:
        log.error("job_enqueue_failed", job_id=str(job.id), error=type(exc).__name__)
        job.status, job.error, job.finished_at = "failed", "The job queue cannot be reached.", utcnow()
        db.commit()
        raise ServiceUnavailable("The job queue cannot be reached. Try again later.") from exc
    return job


def _fail_stuck(db: Session) -> None:
    db.execute(
        update(SyncJob)
        .where(
            SyncJob.status.in_(("queued", "running")),
            func.coalesce(SyncJob.started_at, SyncJob.created_at) < utcnow() - _STUCK_AFTER,
        )
        .values(status="failed", error="The job stopped responding.", finished_at=utcnow())
    )


def run(db: Session, job_id: uuid.UUID) -> None:
    claimed = db.execute(
        update(SyncJob)
        .where(SyncJob.id == job_id, SyncJob.status == "queued")
        .values(status="running", started_at=utcnow())
        .returning(SyncJob.job_type, SyncJob.integration_id)
    ).first()
    db.commit()
    if claimed is None:
        log.warning("job_not_claimable", job_id=str(job_id))
        return
    try:
        outcome = _HANDLERS[claimed.job_type](db, claimed.integration_id)
        status, error = "succeeded", None
        if outcome.pop("_failed", False):
            status, error = "failed", str(outcome.get("reason"))[:1000]
    except Exception as exc:
        db.rollback()
        log.exception("job_failed", job_id=str(job_id), job_type=claimed.job_type)
        outcome, status, error = {}, "failed", f"Unexpected error: {type(exc).__name__}"
    db.execute(
        update(SyncJob)
        .where(SyncJob.id == job_id)
        .values(status=status, error=error, result=outcome, finished_at=utcnow())
    )
    db.commit()
    log.info("job_finished", job_id=str(job_id), job_type=claimed.job_type, status=status)


def _verify_audit(db: Session, _: uuid.UUID | None) -> dict[str, Any]:
    result = audit.verify(db)
    outcome: dict[str, Any] = {
        "checked": result.checked, "head_seq": result.head_seq, "head_hash": result.head_hash
    }  # fmt: skip
    if not result.valid:
        notifications.notify(
            db,
            identity.admin_ids(db),
            title="The audit log failed its check",
            body=result.reason or "",
            severity="critical",
            link="/administration/audit",
        )
        outcome |= {"_failed": True, "reason": result.reason, "broken_at": result.broken_at}
    return outcome


def _cleanup(db: Session, _: uuid.UUID | None) -> dict[str, Any]:
    cutoff = utcnow() - timedelta(days=settings.get_value(db, "retention.sync_jobs_days"))
    jobs = db.execute(delete(SyncJob).where(SyncJob.created_at < cutoff, SyncJob.status.in_(FINISHED)))
    return {
        "sessions": identity.purge_old_sessions(db),
        "notifications": notifications.purge(db, settings.get_value(db, "retention.notifications_days")),
        "health_samples": firewalls.purge_health(db, settings.get_value(db, "retention.health_days")),
        "jobs": jobs.rowcount,  # type: ignore[attr-defined]
    }


def _on_integration(work: Callable[[Session, uuid.UUID], dict[str, Any]]) -> "Handler":
    def handler(db: Session, integration_id: uuid.UUID | None) -> dict[str, Any]:
        if integration_id is None:
            return {"_failed": True, "reason": "The integration is missing."}
        try:
            return work(db, integration_id)
        except (ConnectorError, VaultError) as exc:
            # Expected failures carry a message for people. Nothing in the inventory was changed.
            db.rollback()
            integrations.set_outcome(db, integration_id, error=str(exc))
            return {"_failed": True, "reason": str(exc)}

    return handler


Handler = Callable[[Session, uuid.UUID | None], dict[str, Any]]
_HANDLERS: dict[str, Handler] = {
    "platform.audit_verify": _verify_audit,
    "platform.cleanup": _cleanup,
    "integration.test": _on_integration(firewalls.test_connection),
    "integration.sync": _on_integration(firewalls.sync),
}


def list_jobs(db: Session, params: PageParams, *, status: str | None) -> Any:
    stmt = select(SyncJob)
    if status:
        stmt = stmt.where(SyncJob.status == status)
    return paginate(db, stmt, params, SyncJob.created_at, SyncJob.id)


def get(db: Session, job_id: uuid.UUID) -> SyncJob:
    job = db.get(SyncJob, job_id)
    if job is None:
        raise NotFound("This job does not exist.")
    return job
