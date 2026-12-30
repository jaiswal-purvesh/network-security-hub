import uuid
from collections.abc import Iterable
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.core.errors import NotFound
from app.core.pagination import PageParams, paginate
from app.modules.notifications.infrastructure import Notification


def notify(
    db: Session,
    user_ids: Iterable[uuid.UUID],
    *,
    title: str,
    body: str = "",
    severity: str = "info",
    link: str | None = None,
) -> None:
    """Add a notification for each user in the caller's transaction."""
    db.add_all(Notification(user_id=u, title=title, body=body, severity=severity, link=link) for u in set(user_ids))


def list_for(db: Session, user_id: uuid.UUID, params: PageParams, *, unread_only: bool) -> Any:
    stmt = select(Notification).where(Notification.user_id == user_id)
    if unread_only:
        stmt = stmt.where(Notification.read_at.is_(None))
    return paginate(db, stmt, params, Notification.created_at, Notification.id)


def unread_count(db: Session, user_id: uuid.UUID) -> int:
    stmt = select(func.count()).where(Notification.user_id == user_id, Notification.read_at.is_(None))
    return db.scalar(stmt) or 0


def mark_read(db: Session, user_id: uuid.UUID, notification_id: uuid.UUID) -> Notification:
    row = db.scalar(select(Notification).where(Notification.id == notification_id, Notification.user_id == user_id))
    if row is None:
        raise NotFound("This notification does not exist.")
    row.read_at = row.read_at or utcnow()
    db.commit()
    return row


def mark_all_read(db: Session, user_id: uuid.UUID) -> None:
    db.execute(
        update(Notification)
        .where(Notification.user_id == user_id, Notification.read_at.is_(None))
        .values(read_at=utcnow())
    )
    db.commit()


def purge(db: Session, days: int) -> int:
    cutoff = utcnow() - timedelta(days=days)
    return db.execute(delete(Notification).where(Notification.created_at < cutoff)).rowcount  # type: ignore[attr-defined]
