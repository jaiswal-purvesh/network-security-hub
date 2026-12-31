from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.concurrency import check_version
from app.core.errors import NotFound, Unprocessable
from app.modules.identity import application as identity
from app.modules.identity.domain import Principal
from app.modules.settings.domain import DEFINITIONS, SettingDefinition
from app.modules.settings.infrastructure import SystemSetting


def seed(db: Session) -> None:
    for d in DEFINITIONS.values():
        db.execute(insert(SystemSetting).values(key=d.key, value=d.default).on_conflict_do_nothing())


def list_all(db: Session) -> list[tuple[SettingDefinition, SystemSetting]]:
    rows = {s.key: s for s in db.scalars(select(SystemSetting))}
    return [(d, rows[d.key]) for d in DEFINITIONS.values() if d.key in rows and d.kind != "switch"]


def get_value(db: Session, key: str) -> Any:
    row = db.get(SystemSetting, key)
    return row.value if row else DEFINITIONS[key].default


def get_row(db: Session, key: str) -> SystemSetting:
    row = db.get(SystemSetting, key)
    if row is None:
        raise NotFound("This setting does not exist.")
    return row


def change(
    db: Session, principal: Principal, key: str, value: Any, expected: int
) -> tuple[SettingDefinition, SystemSetting]:
    definition = DEFINITIONS.get(key)
    row = db.scalar(select(SystemSetting).where(SystemSetting.key == key).with_for_update())
    if definition is None or row is None:
        raise NotFound("This setting does not exist.")
    check_version(row.version, expected)
    try:
        clean = definition.validator.validate_python(value)
    except ValidationError as exc:
        raise Unprocessable(f"{definition.label}: {exc.errors()[0]['msg']}.") from exc
    if clean != row.value:
        identity.record(
            db, principal, "setting.update", resource_type="setting", resource_id=key,
            details={"before": row.value, "after": clean},
        )  # fmt: skip
        row.value, row.version, row.updated_by = clean, row.version + 1, principal.user_id
        db.commit()
        db.refresh(row)
    return definition, row
