import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict

from app.core.pagination import Page, PageParams, page_params
from app.modules.audit import application as audit
from app.modules.identity import application as identity
from app.modules.identity.dependencies import Db, require
from app.modules.identity.domain import Principal

router = APIRouter(prefix="/audit-events", tags=["Audit"])


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    seq: int
    occurred_at: datetime
    actor_label: str
    action: str
    outcome: Literal["success", "denied", "failure"]
    resource_type: str | None
    resource_id: str | None
    details: dict[str, Any]
    request_id: str | None
    ip_address: str | None


class ChainOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    valid: bool
    checked: int
    head_seq: int
    head_hash: str
    broken_at: int | None
    reason: str | None


@router.get("", summary="Search the audit log")
def search(
    db: Db,
    _: Annotated[Principal, Depends(require("audit:view"))],
    params: Annotated[PageParams, Depends(page_params)],
    action: Annotated[str | None, Query(max_length=100)] = None,
    outcome: Literal["success", "denied", "failure"] | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
) -> Page[AuditOut]:
    rows, cursor = audit.search(db, params, action=action, outcome=outcome, q=q)
    return Page(items=[AuditOut.model_validate(r) for r in rows], next_cursor=cursor)


@router.post("/verify", summary="Check that the log has not been altered")
def verify(db: Db, principal: Annotated[Principal, Depends(require("audit:view"))]) -> ChainOut:
    result = audit.verify(db)
    identity.record(
        db, principal, "audit.verify", outcome="success" if result.valid else "failure",
        details={"checked": result.checked, "reason": result.reason},
    )  # fmt: skip
    db.commit()
    return ChainOut.model_validate(result)
