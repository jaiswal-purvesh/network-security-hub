import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.concurrency import check_version
from app.core.db import utcnow
from app.core.errors import Conflict, NotFound, Unprocessable
from app.modules.identity import application as identity
from app.modules.identity.domain import Principal
from app.modules.integrations.domain import TYPES, check_base_url
from app.modules.integrations.infrastructure import CredentialReference, Integration
from app.modules.notifications import application as notifications


@dataclass(frozen=True)
class CredentialInput:
    vault_name: str
    secret_name: str
    expires_at: datetime | None
    account_name: str | None = None


def list_all(db: Session) -> list[Integration]:
    return list(db.scalars(select(Integration).order_by(func.lower(Integration.name))))


def get(db: Session, integration_id: uuid.UUID) -> Integration:
    row = db.get(Integration, integration_id)
    if row is None:
        raise NotFound("This integration does not exist.")
    return row


def _address(type_: str, base_url: str | None) -> str | None:
    if type_ not in TYPES:
        raise Unprocessable("This integration type is not supported.")
    if not base_url:
        if TYPES[type_].needs_address:
            raise Unprocessable("This type needs an address, such as https://panorama.example.com.")
        return None
    try:
        return check_base_url(base_url)
    except ValueError as exc:
        raise Unprocessable(f"{exc}.") from exc


def _certificate(pem: str | None) -> str | None:
    if not pem or not pem.strip():
        return None
    if "PRIVATE KEY" in pem:
        raise Unprocessable("This contains a private key. Paste only the certificate.")
    try:
        found = x509.load_pem_x509_certificates(pem.encode())
    except ValueError as exc:
        raise Unprocessable("This is not a certificate in PEM format.") from exc
    return "".join(c.public_bytes(Encoding.PEM).decode() for c in found)


def _set_credential(row: Integration, given: CredentialInput | None, purpose: str = "read") -> None:
    existing = row.credential(purpose)
    if given is None:
        if existing:
            row.credentials.remove(existing)
        return
    if purpose == "write":
        if row.type not in ("panorama", "servicenow"):
            raise Unprocessable("The Hub only reads from this type of system, so it takes no credential for writing.")
        reading = row.credential("read")
        if (
            row.type == "panorama"
            and reading
            and (reading.vault_name, reading.secret_name) == (given.vault_name, given.secret_name)
        ):
            raise Unprocessable("Use a separate account for changes, not the one that reads.")
    if row.type == "servicenow" and not given.account_name:
        raise Unprocessable("ServiceNow needs the user name or client id that belongs to the secret.")
    if existing is None:
        existing = CredentialReference(purpose=purpose, vault_provider="azure_key_vault")
        row.credentials.append(existing)
    existing.vault_name, existing.secret_name = given.vault_name, given.secret_name
    existing.expires_at, existing.account_name = given.expires_at, given.account_name


def _sign_in(type_: str, given: str | None) -> str | None:
    return (given or "oauth") if type_ == "servicenow" else None


def _commit(db: Session) -> None:
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise Conflict("An integration with this name already exists.", code="name_taken") from exc


def create(
    db: Session,
    principal: Principal,
    *,
    name: str,
    type_: str,
    base_url: str | None,
    description: str,
    credential: CredentialInput | None,
    write_credential: CredentialInput | None = None,
    ca_certificate: str | None = None,
    sync_interval_minutes: int = 60,
    sign_in: str | None = None,
) -> Integration:
    row = Integration(
        id=uuid.uuid4(), name=name, type=type_, base_url=_address(type_, base_url), description=description,
        status="not_connected", created_by=principal.user_id, ca_certificate=_certificate(ca_certificate),
        sync_interval_minutes=sync_interval_minutes, sign_in=_sign_in(type_, sign_in),
    )  # fmt: skip
    _set_credential(row, credential)
    _set_credential(row, write_credential, "write")
    db.add(row)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise Conflict("An integration with this name already exists.", code="name_taken") from exc
    identity.record(
        db, principal, "integration.create", resource_type="integration", resource_id=row.id,
        details={"name": name, "type": type_, "address": row.base_url},
    )  # fmt: skip
    others = [u for u in identity.admin_ids(db) if u != principal.user_id]
    notifications.notify(
        db,
        others,
        title=f"Integration added: {name}",
        body=f"{principal.display_name} registered {TYPES[type_].name}. It is not connected yet.",
        link="/administration/integrations",
    )
    _commit(db)
    return row


def edit(
    db: Session,
    principal: Principal,
    integration_id: uuid.UUID,
    expected: int,
    *,
    name: str,
    base_url: str | None,
    description: str,
    enabled: bool,
    credential: CredentialInput | None,
    write_credential: CredentialInput | None = None,
    ca_certificate: str | None = None,
    sync_interval_minutes: int = 60,
    sign_in: str | None = None,
) -> Integration:
    row = db.scalar(select(Integration).where(Integration.id == integration_id).with_for_update(of=Integration))
    if row is None:
        raise NotFound("This integration does not exist.")
    check_version(row.version, expected)
    before = {
        "name": row.name, "address": row.base_url, "enabled": row.status != "disabled",
        "sync_interval_minutes": row.sync_interval_minutes,
    }  # fmt: skip
    simulated = row.data_origin != "live"
    # A simulated integration can never be pointed at a real system, or its data would be mislabelled.
    address = row.base_url if simulated else _address(row.type, base_url)
    if address != row.base_url:
        # A different address is a different system: whatever was proven before no longer counts.
        row.verification, row.last_checked_at = "unverified", None
        row.status = "not_connected"
    row.name, row.base_url, row.description = name, address, description
    if not enabled:
        row.status = "disabled"
    elif row.status == "disabled":
        row.status = "not_connected"
    if not simulated:
        _set_credential(row, credential)
        _set_credential(row, write_credential, "write")
        row.ca_certificate = _certificate(ca_certificate)
        row.sign_in = _sign_in(row.type, sign_in)
    row.updated_at = func.now()  # makes the version move even when only the credential changed
    if sync_interval_minutes != row.sync_interval_minutes:
        row.sync_interval_minutes = sync_interval_minutes
        row.next_sync_at = _after(sync_interval_minutes)
    after = {
        "name": name, "address": address, "enabled": enabled, "sync_interval_minutes": sync_interval_minutes
    }  # fmt: skip
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise Conflict("An integration with this name already exists.", code="name_taken") from exc
    identity.record(
        db, principal, "integration.update", resource_type="integration", resource_id=row.id,
        details={"before": before, "after": after},
    )  # fmt: skip
    _commit(db)
    db.refresh(row)
    return row


def remove(db: Session, principal: Principal, integration_id: uuid.UUID) -> None:
    row = get(db, integration_id)
    name, type_ = row.name, row.type
    db.delete(row)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise Conflict(
            "Its change requests or tickets need their history. Disable the integration instead.",
            code="has_changes",
        ) from exc
    identity.record(
        db, principal, "integration.delete", resource_type="integration", resource_id=integration_id,
        details={"name": name, "type": type_},
    )  # fmt: skip
    db.commit()


def status_counts(db: Session) -> dict[str, int]:
    return dict(db.execute(select(Integration.status, func.count()).group_by(Integration.status)).all())


def search(db: Session, q: str, limit: int) -> list[Integration]:
    return list(
        db.scalars(
            select(Integration)
            .where(Integration.name.icontains(q, autoescape=True) | Integration.base_url.icontains(q, autoescape=True))
            .order_by(Integration.name)
            .limit(limit)
        )
    )


# -- used by the worker


def seed_simulated(db: Session, simulator_url: str) -> None:
    """Development only: register the simulator, labelled as simulated."""
    for name, type_, path in (
        ("Simulated Panorama", "panorama", "/panorama"),
        ("Simulated branch firewall", "panos", "/standalone"),
        ("Simulated ServiceNow", "servicenow", "/servicenow"),
    ):
        address = simulator_url.rstrip("/") + path
        if db.scalar(select(Integration.id).where(Integration.base_url == address)) is None:
            db.add(
                Integration(
                    name=name,
                    type=type_,
                    base_url=address,
                    data_origin="simulated",
                    description="Dummy data from the project's simulator. Not a real system.",
                )
            )


def _after(minutes: int) -> datetime | None:
    return utcnow() + timedelta(minutes=minutes) if minutes else None


def ready_to_sync(db: Session, *, due: bool = False) -> list[Integration]:
    stmt = select(Integration).where(Integration.status != "disabled")
    if due:
        never = Integration.next_sync_at.is_(None) & (Integration.sync_interval_minutes > 0)
        stmt = stmt.where(never | (Integration.next_sync_at <= utcnow()))
    return [
        r
        for r in db.scalars(stmt)
        if TYPES[r.type].connector_available and (r.data_origin == "simulated" or r.credential("read"))
    ]


def plan_next_sync(db: Session, integration_id: uuid.UUID, *, retry_after: int | None = None) -> None:
    """After the interval, or sooner when a failed synchronisation is tried again."""
    interval = db.scalar(select(Integration.sync_interval_minutes).where(Integration.id == integration_id)) or 0
    minutes = min(filter(None, (retry_after, interval)), default=0)
    db.execute(
        update(Integration)
        .where(Integration.id == integration_id)
        .values(next_sync_at=_after(minutes))
        .execution_options(synchronize_session=False)
    )


def set_outcome(
    db: Session, integration_id: uuid.UUID, *, error: str | None, detail: str = "", synced: bool = False
) -> None:
    """Record what the last contact showed. Leaves the version alone: nobody edited the integration."""
    now = utcnow()
    values: dict[str, object] = {
        "status": "error" if error else "connected",
        "status_detail": (error or detail)[:500],
        "last_checked_at": now,
    }
    if synced:
        values["last_synced_at"] = now
    db.execute(
        update(Integration)
        .where(Integration.id == integration_id, Integration.status != "disabled")
        .values(**values)
        .execution_options(synchronize_session=False)
    )


def check_can_connect(row: Integration) -> None:
    kind = TYPES[row.type]
    if not kind.connector_available:
        raise Conflict(f"The connector for {kind.name} arrives in Phase {kind.phase}.", code="no_connector")
    if row.status == "disabled":
        raise Conflict("This integration is disabled. Enable it first.", code="integration_disabled")
    if row.data_origin == "live" and not row.credential("read"):
        raise Conflict("Add the location of a read-only credential first.", code="no_credential")
