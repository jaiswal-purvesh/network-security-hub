"""The part of the inventory that people keep: firewalls added by hand, and details about every firewall."""

import csv
import io
import re
import uuid
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, IPvAnyAddress, StringConstraints, ValidationError, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.concurrency import check_version
from app.core.db import utcnow
from app.core.errors import Conflict, NotFound, Unprocessable
from app.modules.firewalls.domain import ENVIRONMENTS
from app.modules.firewalls.infrastructure import PALO_ALTO, Firewall
from app.modules.identity import application as identity
from app.modules.identity.domain import Principal

MAX_IMPORT_ROWS = 5_000


def _text(limit: int, *, minimum: int = 0) -> Any:
    return Annotated[str, StringConstraints(strip_whitespace=True, min_length=minimum, max_length=limit)]


class Metadata(BaseModel):
    """Editable for every firewall."""

    model_config = ConfigDict(extra="forbid")
    location: _text(100) | None = None  # type: ignore[valid-type]
    environment: Literal["production", "dr", "uat", "test", "development", "lab"] | None = None
    owner: _text(200) | None = None  # type: ignore[valid-type]
    notes: _text(2000) = ""  # type: ignore[valid-type]

    @field_validator("location", "owner", "environment", mode="before")
    @classmethod
    def _empty_is_none(cls, value: Any) -> Any:
        return None if isinstance(value, str) and not value.strip() else value


class Device(BaseModel):
    """Only for a firewall added by hand. For the others the connected system is the source."""

    model_config = ConfigDict(extra="forbid")
    hostname: _text(255, minimum=1)  # type: ignore[valid-type]
    vendor: _text(100, minimum=1) = PALO_ALTO  # type: ignore[valid-type]
    management_ip: str | None = None
    serial: _text(100) | None = None  # type: ignore[valid-type]
    model: _text(100, minimum=1) = "Unknown"  # type: ignore[valid-type]
    version: _text(50, minimum=1) = "Unknown"  # type: ignore[valid-type]

    @field_validator("management_ip", "serial", mode="before")
    @classmethod
    def _empty_is_none(cls, value: Any) -> Any:
        return None if isinstance(value, str) and not value.strip() else value

    @field_validator("management_ip")
    @classmethod
    def _address(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return str(IPvAnyAddress(value.strip()))  # type: ignore[operator]
        except ValueError as exc:
            raise ValueError("this is not an IP address") from exc


def _apply(row: Firewall, data: BaseModel) -> dict[str, Any]:
    changes = {}
    for name, value in data.model_dump().items():
        column = "external_id" if name == "serial" else name
        if getattr(row, column) != value:
            changes[name] = {"before": getattr(row, column), "after": value}
            setattr(row, column, value)
    return changes


def _find_serial(db: Session, serial: str) -> Firewall | None:
    """The one in use first. A firewall that was removed earlier can come back."""
    return db.scalar(
        select(Firewall)
        .where(Firewall.external_id == serial)
        .order_by(Firewall.removed_at.is_not(None), Firewall.integration_id.is_(None))
        .limit(1)
    )


def _find_name(db: Session, hostname: str) -> list[Firewall]:
    stmt = select(Firewall).where(func.lower(Firewall.hostname) == hostname.lower(), Firewall.removed_at.is_(None))
    return list(db.scalars(stmt).unique())


def _refuse_duplicate(db: Session, device: Device, own: uuid.UUID | None = None) -> None:
    if device.serial and (other := _find_serial(db, device.serial)) and other.id != own and not other.removed_at:
        raise Conflict(f"{other.hostname} already has this serial number.", code="duplicate_firewall")
    if any(f.id != own for f in _find_name(db, device.hostname)):
        raise Conflict("A firewall with this name already exists.", code="duplicate_firewall")


def _new(device: Device, metadata: Metadata) -> Firewall:
    row = Firewall(
        id=uuid.uuid4(), integration_id=None, data_origin="manual", connected=None, policy_status="unknown",
        health="unknown", health_reasons=["Not monitored"], provider_attributes={}, last_seen_at=utcnow(), revision=1,
    )  # fmt: skip
    _apply(row, device)
    _apply(row, metadata)
    return row


def _insert(db: Session, device: Device, metadata: Metadata) -> Firewall:
    """A manual record that was removed earlier comes back, with its history."""
    old = _find_serial(db, device.serial) if device.serial else None
    if old and old.integration_id is None and old.removed_at:
        _apply(old, device)
        _apply(old, metadata)
        old.removed_at, old.last_seen_at, old.revision = None, utcnow(), old.revision + 1
        return old
    row = _new(device, metadata)
    db.add(row)
    return row


def _commit(db: Session) -> None:
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise Conflict("Someone just added the same firewall. Reload the list.", code="duplicate_firewall") from exc


def add(db: Session, principal: Principal, device: Device, metadata: Metadata) -> Firewall:
    identity.needs_all_firewalls(principal)  # it would belong to no device group, so its author could not see it
    _refuse_duplicate(db, device)
    row = _insert(db, device, metadata)
    identity.record(
        db, principal, "firewall.create", resource_type="firewall", resource_id=row.id,
        details=device.model_dump() | metadata.model_dump(),
    )  # fmt: skip
    _commit(db)
    db.refresh(row)
    return row


def _locked(db: Session, firewall_id: uuid.UUID) -> Firewall:
    row = db.scalar(select(Firewall).where(Firewall.id == firewall_id).with_for_update(of=Firewall))
    if row is None:
        raise NotFound("This firewall does not exist.")
    return row


def edit(
    db: Session, principal: Principal, firewall_id: uuid.UUID, expected: int, metadata: Metadata, device: Device | None
) -> Firewall:
    row = _locked(db, firewall_id)
    check_version(row.revision, expected)
    changes: dict[str, Any] = {}
    if device is not None:
        if row.integration_id is not None:
            raise Conflict(
                "Name, address, model and version come from the connected system and cannot be edited here.",
                code="managed_by_system",
            )
        _refuse_duplicate(db, device, own=row.id)
        changes |= _apply(row, device)
    changes |= _apply(row, metadata)
    if changes:
        row.revision += 1
        identity.record(
            db, principal, "firewall.update", resource_type="firewall", resource_id=row.id,
            details={"firewall": row.hostname, "changes": changes},
        )  # fmt: skip
        _commit(db)
        db.refresh(row)
    return row


def remove(db: Session, principal: Principal, firewall_id: uuid.UUID) -> None:
    row = _locked(db, firewall_id)
    if row.integration_id is not None:
        raise Conflict(
            "This firewall comes from a connected system. It is marked as removed when that system stops reporting it.",
            code="managed_by_system",
        )
    if row.removed_at is None:
        row.removed_at = utcnow()
        identity.record(
            db, principal, "firewall.remove", resource_type="firewall", resource_id=row.id,
            details={"firewall": row.hostname, "serial": row.external_id},
        )  # fmt: skip
        db.commit()


# -- CSV import

_NAMES = {
    "firewall_name": "hostname", "name": "hostname", "host_name": "hostname", "serial_number": "serial",
    "management_address": "management_ip", "ip": "management_ip", "ip_address": "management_ip",
    "device_model": "model", "pan_os_version": "version", "pan_os": "version", "software_version": "version",
    "site": "location", "env": "environment",
}  # fmt: skip
_DEVICE = tuple(Device.model_fields)
_METADATA = tuple(Metadata.model_fields)
_ENVIRONMENT_NAMES = {label.lower(): code for code, label in ENVIRONMENTS.items()} | {
    "prod": "production", "disaster_recovery": "dr", "dev": "development",
}  # fmt: skip


@dataclass
class Line:
    line: int
    name: str
    action: Literal["add", "update", "unchanged", "error"]
    detail: str = ""


@dataclass
class ImportResult:
    lines: list[Line] = field(default_factory=list)
    ignored_columns: list[str] = field(default_factory=list)
    applied: bool = False


def _column(title: str) -> str:
    key = re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")
    return _NAMES.get(key, key)


def _read(text: str) -> tuple[list[str], list[tuple[int, list[str]]]]:
    text = text.removeprefix("\ufeff")
    head = text.split("\n", 1)[0]
    delimiter = max(",;\t", key=head.count)  # Excel writes semicolons in many countries
    reader = csv.reader(io.StringIO(text), delimiter=delimiter, strict=True)
    try:
        rows = [(reader.line_num, row) for row in reader if any(c.strip() for c in row)]
    except csv.Error as exc:
        raise Unprocessable(f"This is not a valid CSV file. Line {reader.line_num}: {exc}.") from exc
    if len(rows) < 2:
        raise Unprocessable("The file needs a line with column names and at least one firewall.")
    if len(rows) - 1 > MAX_IMPORT_ROWS:
        raise Unprocessable(f"The file has more than {MAX_IMPORT_ROWS:,} firewalls. Split it.")
    columns = [_column(c) for c in rows[0][1]]
    known = [c for c in columns if c in _DEVICE or c in _METADATA]
    if "hostname" not in known and "serial" not in known:
        raise Unprocessable("The file needs a column named name or serial.")
    if len(known) != len(set(known)):
        raise Unprocessable("Two columns have the same meaning. Keep one of them.")
    return columns, rows[1:]


def import_csv(db: Session, principal: Principal, text: str, *, apply: bool) -> ImportResult:
    """All or nothing. An empty cell leaves the value as it is."""
    identity.needs_all_firewalls(principal)
    columns, rows = _read(text)
    result = ImportResult(ignored_columns=[c for c in columns if c not in _DEVICE and c not in _METADATA])
    seen: set[uuid.UUID | str] = set()
    for number, cells in rows:
        # The exporter puts a quote before text that looks like a formula. Take it away again.
        values = {c: re.sub(r"^'(?=[=+\-@])", "", v.strip()) for c, v in zip(columns, cells, strict=False) if v.strip()}
        line = Line(number, values.get("hostname") or values.get("serial") or "", "error")
        result.lines.append(line)
        try:
            _import_line(db, line, values, seen)
        except ValidationError as exc:
            first = exc.errors()[0]
            line.detail = f"{first['loc'][0]}: {first['msg'].removeprefix('Value error, ')}"
        except (Conflict, Unprocessable) as exc:
            line.detail = exc.detail
    failed = any(x.action == "error" for x in result.lines)
    if not apply:
        db.rollback()
        return result
    if failed:
        db.rollback()
        raise Unprocessable("The file has errors, so nothing was imported. Check it again.", code="import_errors")
    counts = {a: sum(x.action == a for x in result.lines) for a in ("add", "update", "unchanged")}
    identity.record(db, principal, "firewall.import", resource_type="firewall", details=counts)
    _commit(db)
    result.applied = True
    return result


def _import_line(db: Session, line: Line, values: dict[str, str], seen: set[uuid.UUID | str]) -> None:
    if environment := values.get("environment"):
        values["environment"] = _ENVIRONMENT_NAMES.get(environment.lower(), environment.lower())
    row = _find_serial(db, values["serial"]) if "serial" in values else None
    if row is not None and row.removed_at:
        row = None
    if row is None and "hostname" in values:
        named = _find_name(db, values["hostname"])
        if len(named) > 1:
            raise Conflict("More than one firewall has this name. Add its serial number.")
        if named and values.get("serial") and named[0].external_id not in (None, values["serial"]):
            raise Conflict(f"{named[0].hostname} already exists with another serial number.")
        row = named[0] if named else None
    keys: set[uuid.UUID | str] = (
        {row.id} if row else {v.lower() for k in ("serial", "hostname") if (v := values.get(k))}
    )
    if keys & seen:
        raise Conflict("This firewall is in the file twice.")
    seen |= keys
    given = {k: v for k, v in values.items() if k in _METADATA}
    technical = {k: v for k, v in values.items() if k in _DEVICE}
    if row is None:
        added = _insert(db, Device.model_validate(technical), Metadata.model_validate(given))
        db.flush()
        seen.add(added.id)
        line.action = "add"
        return
    line.name = row.hostname
    current = {k: getattr(row, k) for k in _METADATA}
    changes = _apply(row, Metadata.model_validate(current | given))
    if row.integration_id is None:
        before = {k: getattr(row, "external_id" if k == "serial" else k) for k in _DEVICE}
        changes |= _apply(row, Device.model_validate(before | technical))
    if changes:
        row.revision += 1
        line.action, line.detail = "update", ", ".join(changes)
    else:
        line.action = "unchanged"
