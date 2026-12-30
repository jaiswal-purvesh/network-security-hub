from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, StrictInt, StrictStr

from app.core.concurrency import expected_version
from app.modules.identity.dependencies import Db, SignedIn, require
from app.modules.identity.domain import Principal
from app.modules.settings import application as settings
from app.modules.settings.domain import SettingDefinition
from app.modules.settings.infrastructure import SystemSetting

router = APIRouter(tags=["Settings"])


class SettingOut(BaseModel):
    key: str
    label: str
    description: str
    kind: Literal["text", "number"]
    value: str | int
    version: int
    updated_at: datetime

    @classmethod
    def of(cls, d: SettingDefinition, row: SystemSetting) -> "SettingOut":
        return cls(
            key=d.key, label=d.label, description=d.description, kind=d.kind,  # type: ignore[arg-type]
            value=row.value, version=row.version, updated_at=row.updated_at,
        )  # fmt: skip


class SettingIn(BaseModel):
    value: StrictStr | StrictInt


class Announcement(BaseModel):
    text: str


@router.get("/settings", summary="Platform settings")
def list_all(db: Db, _: Annotated[Principal, Depends(require("settings:view"))]) -> list[SettingOut]:
    return [SettingOut.of(d, r) for d, r in settings.list_all(db)]


@router.put("/settings/{key}", summary="Change a setting (needs If-Match)")
def change(
    key: str,
    body: SettingIn,
    db: Db,
    principal: Annotated[Principal, Depends(require("settings:manage"))],
    version: Annotated[int, Depends(expected_version)],
) -> SettingOut:
    return SettingOut.of(*settings.change(db, principal, key, body.value, version))


@router.get("/announcement", summary="The current announcement")
def announcement(db: Db, _: SignedIn) -> Announcement:
    return Announcement(text=settings.get_value(db, "ui.announcement"))
