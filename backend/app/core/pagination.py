"""Cursor pagination, newest first. The cursor is opaque to clients."""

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


def _encode(moment: datetime, id_: uuid.UUID) -> str:
    return base64.urlsafe_b64encode(json.dumps([moment.isoformat(), str(id_)]).encode()).decode()


def _decode(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        moment, id_ = json.loads(base64.urlsafe_b64decode(cursor.encode()))
        return datetime.fromisoformat(moment), uuid.UUID(id_)
    except (ValueError, TypeError, AttributeError, binascii.Error) as exc:
        raise AppError("The page cursor is not valid.", code="invalid_cursor") from exc


def paginate(
    db: Session,
    stmt: Select[Any],
    params: PageParams,
    time_col: InstrumentedAttribute[datetime],
    id_col: InstrumentedAttribute[uuid.UUID],
) -> tuple[Sequence[Any], str | None]:
    if params.cursor:
        stmt = stmt.where(tuple_(time_col, id_col) < tuple_(*_decode(params.cursor)))
    rows = db.scalars(stmt.order_by(time_col.desc(), id_col.desc()).limit(params.limit + 1)).unique().all()
    if len(rows) <= params.limit:
        return rows, None
    last = rows[params.limit - 1]
    return rows[: params.limit], _encode(getattr(last, time_col.key), getattr(last, id_col.key))
