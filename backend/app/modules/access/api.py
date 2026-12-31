import uuid
from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.core.concurrency import expected_version
from app.modules.access import application as access
from app.modules.access.infrastructure import AccessRule
from app.modules.access.visibility import switched_on
from app.modules.identity.dependencies import Db, require
from app.modules.identity.domain import Principal

router = APIRouter(tags=["Access"])
CanView = Annotated[Principal, Depends(require("user:view"))]
CanManage = Annotated[Principal, Depends(require("user:manage"))]


class ScopeRef(BaseModel):
    id: uuid.UUID
    name: str


class AccessRuleOut(BaseModel):
    id: uuid.UUID
    name: str
    group_id: str
    all_firewalls: bool
    scopes: list[ScopeRef]
    users: int
    revision: int

    @classmethod
    def of(cls, db: Db, r: AccessRule, users: int) -> "AccessRuleOut":
        return cls(
            id=r.id, name=r.name, group_id=r.group_id, all_firewalls=r.all_firewalls, users=users, revision=r.revision,
            scopes=[
                ScopeRef(id=i, name=n) for i, n in sorted(access.labels(db, r.scopes).items(), key=lambda x: x[1])
            ],
        )  # fmt: skip


class AccessOut(BaseModel):
    limited: bool
    rules: list[AccessRuleOut]
    # Active users who see nothing while the limit is on. Shown before it is switched on.
    without_access: list[str]


class AccessRuleIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
    # An object id with Entra ID. The development provider uses short names.
    group_id: Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9-]{3,100}$")]
    all_firewalls: bool = False
    scope_ids: Annotated[list[uuid.UUID], Field(max_length=200)] = []


class SwitchIn(BaseModel):
    limited: bool


def _out(db: Db) -> AccessOut:
    return AccessOut(
        limited=switched_on(db),
        rules=[AccessRuleOut.of(db, r, n) for r, n in access.list_rules(db)],
        without_access=[u.display_name for u in access.without_access(db)],
    )


@router.get("/access", summary="Which Entra group sees which device groups")
def overview(db: Db, _: CanView) -> AccessOut:
    return _out(db)


@router.put("/access", summary="Switch the limit by device group on or off")
def switch(body: SwitchIn, db: Db, principal: CanManage) -> AccessOut:
    access.switch(db, principal, body.limited)
    return _out(db)


@router.post("/access/rules", summary="Add an access rule", status_code=201)
def create(body: AccessRuleIn, db: Db, principal: CanManage) -> AccessOut:
    access.save(db, principal, None, None, **body.model_dump())
    return _out(db)


@router.put("/access/rules/{rule_id}", summary="Change an access rule (needs If-Match)")
def update(
    rule_id: uuid.UUID,
    body: AccessRuleIn,
    db: Db,
    principal: CanManage,
    version: Annotated[int, Depends(expected_version)],
) -> AccessOut:
    access.save(db, principal, rule_id, version, **body.model_dump())
    return _out(db)


@router.delete("/access/rules/{rule_id}", summary="Remove an access rule")
def delete(rule_id: uuid.UUID, db: Db, principal: CanManage) -> AccessOut:
    access.remove(db, principal, rule_id)
    return _out(db)
