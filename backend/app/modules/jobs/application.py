"""Background jobs. The row in sync_jobs is the truth; the queue only carries its id."""

import contextlib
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
from app.modules.assessment import application as assessment
from app.modules.audit import application as audit
from app.modules.changes import application as changes
from app.modules.firewalls import application as firewalls
from app.modules.identity import application as identity
from app.modules.identity.domain import Principal
from app.modules.integrations import application as integrations
from app.modules.jobs.domain import FINISHED, RETRY_AFTER, SYNC
from app.modules.jobs.infrastructure import SyncJob
from app.modules.network import application as network
from app.modules.notifications import application as notifications
from app.modules.policies import application as policies
from app.modules.settings import application as settings
from app.modules.tickets import application as tickets
from app.modules.validation import application as validation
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
    trigger, attempt = "manual" if principal else "schedule", 1
    if trigger == "schedule" and job_type == SYNC and integration_id:
        last = _last_sync(db, integration_id)
        if last and last.status == "failed" and last.retryable and last.attempt <= len(RETRY_AFTER):
            trigger, attempt = "retry", last.attempt + 1
    job = SyncJob(
        id=uuid.uuid4(), job_type=job_type, status="queued", integration_id=integration_id,
        trigger=trigger, attempt=attempt,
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
    if job_type == SYNC and integration_id:
        integrations.plan_next_sync(db, integration_id)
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


def start_or_join(
    db: Session, job_type: str, enqueue: Enqueue, integration_id: uuid.UUID, principal: Principal | None = None
) -> None:
    """For work that waits in a table. A job that is already there takes it along, or the schedule starts the next."""
    with contextlib.suppress(Conflict):
        start(db, job_type, enqueue, principal=principal, integration_id=integration_id)


def _last_sync(db: Session, integration_id: uuid.UUID, *, before: uuid.UUID | None = None) -> SyncJob | None:
    stmt = select(SyncJob).where(
        SyncJob.integration_id == integration_id, SyncJob.job_type == SYNC, SyncJob.status.in_(FINISHED)
    )
    if before:
        stmt = stmt.where(SyncJob.id != before)
    return db.scalar(stmt.order_by(SyncJob.created_at.desc(), SyncJob.id.desc()).limit(1))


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
        .returning(SyncJob.job_type, SyncJob.integration_id, SyncJob.attempt)
    ).first()
    db.commit()
    if claimed is None:
        log.warning("job_not_claimable", job_id=str(job_id))
        return
    retryable = False
    try:
        outcome = _HANDLERS[claimed.job_type](db, claimed.integration_id)
        status, error = "succeeded", None
        retryable = outcome.pop("_temporary", False)
        if outcome.pop("_failed", False):
            status, error = "failed", str(outcome.pop("reason", ""))[:1000]
    except Exception as exc:
        db.rollback()
        log.exception("job_failed", job_id=str(job_id), job_type=claimed.job_type)
        outcome, status, error = {}, "failed", f"Unexpected error: {type(exc).__name__}"
        retryable = True
        if claimed.integration_id and claimed.job_type != "tickets.validate":
            integrations.set_outcome(db, claimed.integration_id, error=error)
    db.execute(
        update(SyncJob)
        .where(SyncJob.id == job_id)
        .values(status=status, error=error, result=outcome, finished_at=utcnow(), retryable=retryable)
    )
    if status == "failed" and claimed.job_type == SYNC and claimed.integration_id:
        _after_failed_sync(db, job_id, claimed.integration_id, claimed.attempt, error or "", retryable)
    db.commit()
    log.info("job_finished", job_id=str(job_id), job_type=claimed.job_type, status=status)


def _after_failed_sync(
    db: Session, job_id: uuid.UUID, integration_id: uuid.UUID, attempt: int, error: str, retryable: bool
) -> None:
    again = retryable and attempt <= len(RETRY_AFTER)
    if again:
        integrations.plan_next_sync(db, integration_id, retry_after=RETRY_AFTER[attempt - 1])
    row = integrations.get(db, integration_id)
    log.warning("sync_failed", integration=row.name, attempt=attempt, retry=again, reason=error)
    last = _last_sync(db, integration_id, before=job_id)
    if last and last.status == "failed":
        return  # told already; one message per problem, not one per attempt
    label = " (simulated)" if row.data_origin != "live" else ""
    people = {*identity.admin_ids(db), *identity.ids_with_role(db, "firewall_engineer")}
    notifications.notify(
        db,
        sorted(people),
        title=f"Synchronisation failed: {row.name}{label}",
        body=f"{error} The Hub shows the data from the last successful synchronisation."
        + (" It tries again on its own." if again else ""),
        severity="critical",
        link=f"/administration/integrations?open={integration_id}"
        if row.type == tickets.SERVICENOW
        else f"/firewalls/sync?integration={integration_id}",
    )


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
        **policies.purge(
            db,
            history_days=settings.get_value(db, "retention.rule_history_days"),
            snapshot_days=settings.get_value(db, "retention.policy_snapshots_days"),
        ),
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
            return {"_failed": True, "reason": str(exc), "_temporary": getattr(exc, "temporary", False)}

    return handler


def _test(db: Session, integration_id: uuid.UUID) -> dict[str, Any]:
    servicenow = integrations.get(db, integration_id).type == tickets.SERVICENOW
    return (tickets if servicenow else firewalls).test_connection(db, integration_id)


def _notes(db: Session, integration_id: uuid.UUID | None) -> dict[str, Any]:
    """A note that was refused says nothing about the connection for reading, so that keeps its status."""
    if integration_id is None:
        return {"_failed": True, "reason": "The integration is missing."}
    try:
        return tickets.send_comments(db, integration_id)
    except (ConnectorError, VaultError) as exc:
        db.rollback()
        return {"_failed": True, "reason": str(exc)}


def _validate(db: Session, integration_id: uuid.UUID | None) -> dict[str, Any]:
    if integration_id is None:
        return {"_failed": True, "reason": "The integration is missing."}
    return validation.run(db, integration_id)


def _synchronise(db: Session, integration_id: uuid.UUID) -> dict[str, Any]:
    if integrations.get(db, integration_id).type == tickets.SERVICENOW:
        return tickets.sync(db, integration_id)
    found = firewalls.sync(db, integration_id)
    try:
        found |= policies.sync(db, integration_id)
    except ConnectorError as exc:
        # The firewalls are up to date. Say so, and keep the rules of the last good synchronisation.
        db.rollback()
        reason = f"The firewalls were updated, but the rules could not be read. {exc}"
        integrations.set_outcome(db, integration_id, error=reason)
        return found | {"_failed": True, "reason": reason, "_temporary": exc.temporary}
    changes.link_rules(db, integration_id)
    moved = found["rules_added"] or found["rules_changed"] or found["rules_removed"]
    try:
        # A firewall without routes makes a path unknown. That is no reason to call the synchronisation failed.
        found |= network.read_firewalls(db, integration_id)
    except ConnectorError as exc:
        db.rollback()
        log.warning("network_reading_failed", reason=str(exc))
        found["routes_failed"] = -1
    if moved or found.pop("routes_changed", False):
        validation.mark(db, origin=integrations.get(db, integration_id).data_origin)
    detail = integrations.get(db, integration_id).status_detail or ""
    integrations.set_outcome(db, integration_id, error=None, detail=detail, synced=True)
    return found


Handler = Callable[[Session, uuid.UUID | None], dict[str, Any]]
_HANDLERS: dict[str, Handler] = {
    "platform.audit_verify": _verify_audit,
    "platform.cleanup": _cleanup,
    "assessment.run": lambda db, _: assessment.run(db),
    "integration.test": _on_integration(_test),
    "integration.sync": _on_integration(_synchronise),
    "tickets.fetch": _on_integration(tickets.fetch),
    "tickets.notes": _notes,
    "tickets.validate": _validate,
}


def list_jobs(
    db: Session,
    params: PageParams,
    *,
    status: str | None,
    job_type: str | None = None,
    integration: uuid.UUID | None = None,
) -> Any:
    stmt = select(SyncJob)
    if job_type:
        stmt = stmt.where(SyncJob.job_type == job_type)
    if integration:
        stmt = stmt.where(SyncJob.integration_id == integration)
    if status:
        stmt = stmt.where(SyncJob.status == status)
    return paginate(db, stmt, params, SyncJob.created_at, SyncJob.id)


def get(db: Session, job_id: uuid.UUID) -> SyncJob:
    job = db.get(SyncJob, job_id)
    if job is None:
        raise NotFound("This job does not exist.")
    return job
