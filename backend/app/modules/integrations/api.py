import uuid
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Response
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints

from app.core.concurrency import expected_version
from app.modules.identity.dependencies import Db, require
from app.modules.identity.domain import Principal
from app.modules.integrations import application as integrations
from app.modules.integrations.domain import TYPES
from app.modules.integrations.infrastructure import Integration
from app.modules.jobs import application as jobs
from app.modules.jobs.api import JobOut, get_enqueue

router = APIRouter(prefix="/integrations", tags=["Integrations"])

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=100)]
TypeCode = Literal[
    "panorama", "panos", "servicenow", "scm", "fortigate", "azure_firewall", "aws", "azure", "oci", "gcp", "akamai",
]  # fmt: skip
SignIn = Literal["oauth", "basic"]
Account = Annotated[str, Field(pattern=r"^[A-Za-z0-9_.@-]{1,63}$")]


class CredentialIn(BaseModel):
    """Where the secret is kept. There is deliberately no field for the secret itself."""

    model_config = ConfigDict(extra="forbid")
    vault_name: Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]$")]
    secret_name: Annotated[str, Field(pattern=r"^[A-Za-z0-9-]{1,127}$")]
    expires_at: AwareDatetime | None = None
    # ServiceNow: the user name or the client id.
    account_name: Account | None = None


class WriteCredentialIn(CredentialIn):
    """Panorama: the account the executor uses for approved changes. ServiceNow: the account for work notes."""

    account_name: Account  # type: ignore[assignment]


class CredentialOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    purpose: Literal["read", "write"]
    vault_name: str
    secret_name: str
    account_name: str | None
    expires_at: datetime | None


class IntegrationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Name
    base_url: Annotated[str, Field(max_length=300)] | None = None
    description: Annotated[str, Field(max_length=500)] = ""
    credential: CredentialIn | None = None
    write_credential: WriteCredentialIn | None = None
    ca_certificate: Annotated[str, Field(max_length=20_000)] | None = None
    # 0 means only by hand.
    sync_interval_minutes: Literal[0, 15, 30, 60, 120, 240, 480, 720, 1440] = 60
    sign_in: SignIn | None = None  # ServiceNow only

    def credential_input(self) -> integrations.CredentialInput | None:
        c = self.credential
        return integrations.CredentialInput(c.vault_name, c.secret_name, c.expires_at, c.account_name) if c else None

    def write_input(self) -> integrations.CredentialInput | None:
        c = self.write_credential
        return integrations.CredentialInput(c.vault_name, c.secret_name, c.expires_at, c.account_name) if c else None


class IntegrationCreate(IntegrationIn):
    type: TypeCode


class IntegrationUpdate(IntegrationIn):
    enabled: bool = True


class IntegrationOut(BaseModel):
    id: uuid.UUID
    name: str
    type: TypeCode
    type_name: str
    base_url: str | None
    description: str
    status: Literal["not_connected", "connected", "error", "disabled"]
    status_detail: str | None
    verification: Literal["unverified", "verified"]
    data_origin: Literal["live", "simulated", "demo"]
    connector_available: bool
    connector_phase: int
    last_checked_at: datetime | None
    last_synced_at: datetime | None
    sync_interval_minutes: int
    sign_in: SignIn | None
    next_sync_at: datetime | None
    ca_certificate: str | None
    credentials: list[CredentialOut]
    version: int
    created_at: datetime
    updated_at: datetime

    @classmethod
    def of(cls, row: Integration) -> "IntegrationOut":
        kind = TYPES[row.type]
        return cls.model_validate(
            {
                **{f: getattr(row, f) for f in cls.model_fields if hasattr(row, f)},
                "credentials": [CredentialOut.model_validate(c) for c in row.credentials],
                "type_name": kind.name,
                "connector_available": kind.connector_available,
                "connector_phase": kind.phase,
            }
        )


class TypeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    code: TypeCode
    name: str
    phase: int
    needs_address: bool
    connector_available: bool


CanView = Annotated[Principal, Depends(require("integration:view"))]
CanManage = Annotated[Principal, Depends(require("integration:manage"))]


@router.get("/types", summary="Supported integration types")
def types(_: CanView) -> list[TypeOut]:
    return [TypeOut.model_validate(t) for t in TYPES.values()]


@router.get("", summary="List integrations")
def list_all(db: Db, _: CanView) -> list[IntegrationOut]:
    return [IntegrationOut.of(r) for r in integrations.list_all(db)]


@router.post("", summary="Register an integration", status_code=201)
def create(body: IntegrationCreate, db: Db, principal: CanManage, response: Response) -> IntegrationOut:
    row = integrations.create(
        db, principal, name=body.name, type_=body.type, base_url=body.base_url,
        description=body.description, credential=body.credential_input(),
        write_credential=body.write_input(), ca_certificate=body.ca_certificate,
        sync_interval_minutes=body.sync_interval_minutes, sign_in=body.sign_in,
    )  # fmt: skip
    response.headers["ETag"] = f'"{row.version}"'
    return IntegrationOut.of(row)


@router.get("/{integration_id}", summary="One integration")
def get(integration_id: uuid.UUID, db: Db, _: CanView, response: Response) -> IntegrationOut:
    row = integrations.get(db, integration_id)
    response.headers["ETag"] = f'"{row.version}"'
    return IntegrationOut.of(row)


@router.put("/{integration_id}", summary="Edit an integration (needs If-Match)")
def edit(
    integration_id: uuid.UUID,
    body: IntegrationUpdate,
    db: Db,
    principal: CanManage,
    response: Response,
    version: Annotated[int, Depends(expected_version)],
) -> IntegrationOut:
    row = integrations.edit(
        db, principal, integration_id, version, name=body.name, base_url=body.base_url,
        description=body.description, enabled=body.enabled, credential=body.credential_input(),
        write_credential=body.write_input(),
        ca_certificate=body.ca_certificate,
        sync_interval_minutes=body.sync_interval_minutes, sign_in=body.sign_in,
    )  # fmt: skip
    response.headers["ETag"] = f'"{row.version}"'
    return IntegrationOut.of(row)


@router.post("/{integration_id}/test", summary="Test the connection", status_code=202)
def test(
    integration_id: uuid.UUID,
    db: Db,
    principal: Annotated[Principal, Depends(require("integration:sync"))],
    enqueue: Annotated[jobs.Enqueue, Depends(get_enqueue)],
) -> JobOut:
    integrations.check_can_connect(integrations.get(db, integration_id))
    return JobOut.of(jobs.start(db, "integration.test", enqueue, principal=principal, integration_id=integration_id))


@router.post("/{integration_id}/sync", summary="Synchronise now", status_code=202)
def sync(
    integration_id: uuid.UUID,
    db: Db,
    principal: Annotated[Principal, Depends(require("integration:sync"))],
    enqueue: Annotated[jobs.Enqueue, Depends(get_enqueue)],
) -> JobOut:
    integrations.check_can_connect(integrations.get(db, integration_id))
    return JobOut.of(jobs.start(db, "integration.sync", enqueue, principal=principal, integration_id=integration_id))


@router.delete("/{integration_id}", summary="Remove an integration", status_code=204)
def remove(integration_id: uuid.UUID, db: Db, principal: CanManage) -> None:
    integrations.remove(db, principal, integration_id)
