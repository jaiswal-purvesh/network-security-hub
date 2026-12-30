"""Cursor pagination. The cursor is opaque to clients."""

import base64
import binascii
import json
import uuid
from collections.abc import Sequence
from datetime import datetime
from typing import Annotated, Any

from fastapi import Query
from pydantic import BaseModel
from sqlalchemy import Select, tuple_
from sqlalchemy.orm import InstrumentedAttribute, Session

from app.core.errors import AppError


class Page[T](BaseModel):
    items: list[T]
    next_cursor: str | None


class PageParams(BaseModel):
    limit: Annotated[int, Query(ge=1, le=200)] = 50
    cursor: Annotated[str | None, Query(max_length=300)] = None


def page_params(
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: Annotated[str | None, Query(max_length=300)] = None,
) -> PageParams:
    return PageParams(limit=limit, cursor=cursor)


def _encode(value: datetime | str, id_: uuid.UUID) -> str:
    raw = value.isoformat() if isinstance(value, datetime) else value
    return base64.urlsafe_b64encode(json.dumps([raw, str(id_)]).encode()).decode()


def _decode(cursor: str, *, is_time: bool) -> tuple[datetime | str, uuid.UUID]:
    try:
        raw, id_ = json.loads(base64.urlsafe_b64decode(cursor.encode()))
        return datetime.fromisoformat(raw) if is_time else str(raw), uuid.UUID(id_)
    except (ValueError, TypeError, AttributeError, binascii.Error) as exc:
        raise AppError("The page cursor is not valid.", code="invalid_cursor") from exc


def paginate(
    db: Session,
    stmt: Select[Any],
    params: PageParams,
    sort_col: InstrumentedAttribute[Any],
    id_col: InstrumentedAttribute[uuid.UUID],
    *,
    ascending: bool = False,
) -> tuple[Sequence[Any], str | None]:
    """Newest first by a time column, or A to Z by a text column with ascending=True."""
    position = tuple_(sort_col, id_col)
    if params.cursor:
        start = tuple_(*_decode(params.cursor, is_time=not ascending))
        stmt = stmt.where(position > start if ascending else position < start)
    order = (sort_col.asc(), id_col.asc()) if ascending else (sort_col.desc(), id_col.desc())
    rows = db.scalars(stmt.order_by(*order).limit(params.limit + 1)).unique().all()
    if len(rows) <= params.limit:
        return rows, None
    last = rows[params.limit - 1]
    return rows[: params.limit], _encode(getattr(last, sort_col.key), getattr(last, id_col.key))
