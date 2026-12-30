"""Published interface of the audit module: `record` and `verify`."""

import uuid
from typing import Any

import structlog
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.core.logging import redact, request_id_var
from app.core.pagination import PageParams, paginate
from app.modules.audit.domain import GENESIS, ChainResult, entry_hash, verify_chain
from app.modules.audit.infrastructure import AuditLog

log = structlog.get_logger(__name__)
_CHAIN_LOCK = 7_301_001  # any constant; it identifies the chain's advisory lock


def record(
    db: Session,
    *,
    action: str,
    actor_id: uuid.UUID | None,
    actor_label: str,
    outcome: str = "success",
    resource_type: str | None = None,
    resource_id: object | None = None,
    details: dict[str, Any] | None = None,
    ip_address: str | None = None,
) -> AuditLog:
    """Add an entry in the caller's transaction, so a change and its record commit together."""
    db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _CHAIN_LOCK})
    head = db.execute(select(AuditLog.seq, AuditLog.entry_hash).order_by(AuditLog.seq.desc()).limit(1)).first()
    entry = AuditLog(
        seq=(head.seq if head else 0) + 1,
        occurred_at=utcnow(),
        actor_id=actor_id,
        actor_label=actor_label,
        action=action,
        outcome=outcome,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        details=redact(details or {}),
        request_id=request_id_var.get(),
        ip_address=ip_address,
        prev_hash=head.entry_hash if head else GENESIS,
    )
    entry.entry_hash = entry_hash(entry)
    db.add(entry)
    db.flush()
    return entry


def verify(db: Session) -> ChainResult:
    rows = db.scalars(select(AuditLog).order_by(AuditLog.seq).execution_options(yield_per=1000))
    result = verify_chain(rows)
    # The head goes to the log stream too. A copy outside the database exposes a rewritten chain.
    log.info("audit_chain_checked", valid=result.valid, head_seq=result.head_seq, head_hash=result.head_hash)
    return result


def search(
    db: Session, params: PageParams, *, action: str | None, outcome: str | None, q: str | None
) -> tuple[Any, str | None]:
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action.startswith(action, autoescape=True))
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome)
    if q:
        stmt = stmt.where(
            AuditLog.actor_label.icontains(q, autoescape=True)
            | AuditLog.action.icontains(q, autoescape=True)
            | AuditLog.resource_id.icontains(q, autoescape=True)
        )
    return paginate(db, stmt, params, AuditLog.occurred_at, AuditLog.id)


def count_since(db: Session, since: Any) -> int:
    return db.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.occurred_at >= since)) or 0
