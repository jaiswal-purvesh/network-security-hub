import uuid
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict

from app.core.pagination import Page, PageParams, page_params
from app.modules.identity.dependencies import Db, SignedIn
from app.modules.notifications import application as notifications

router = APIRouter(prefix="/notifications", tags=["Notifications"])


class NotificationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    severity: Literal["info", "success", "warning", "critical"]
    title: str
    body: str
    link: str | None
    read_at: datetime | None
    created_at: datetime


class UnreadCount(BaseModel):
    unread: int


@router.get("", summary="My notifications")
def list_mine(
    db: Db,
    principal: SignedIn,
    params: Annotated[PageParams, Depends(page_params)],
    unread_only: bool = False,
) -> Page[NotificationOut]:
    rows, cursor = notifications.list_for(db, principal.user_id, params, unread_only=unread_only)
    return Page(items=[NotificationOut.model_validate(r) for r in rows], next_cursor=cursor)


@router.get("/unread-count", summary="How many I have not read")
def unread(db: Db, principal: SignedIn) -> UnreadCount:
    return UnreadCount(unread=notifications.unread_count(db, principal.user_id))


@router.post("/read-all", summary="Mark all as read")
def read_all(db: Db, principal: SignedIn) -> UnreadCount:
    notifications.mark_all_read(db, principal.user_id)
    return UnreadCount(unread=0)


@router.post("/{notification_id}/read", summary="Mark one as read")
def read(notification_id: uuid.UUID, db: Db, principal: SignedIn) -> NotificationOut:
    return NotificationOut.model_validate(notifications.mark_read(db, principal.user_id, notification_id))
