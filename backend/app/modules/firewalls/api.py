import uuid
from datetime import date, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, Field

from app.core.concurrency import expected_version
from app.core.db import utcnow
from app.core.export import FileFormat, check_size, download
from app.core.pagination import Page, PageParams, page_params
from app.modules.firewalls import application as firewalls
from app.modules.firewalls import inventory
from app.modules.firewalls.domain import ENVIRONMENTS, Support, support
from app.modules.firewalls.infrastructure import PALO_ALTO, Firewall
from app.modules.identity import application as identity
from app.modules.identity.dependencies import Db, require
from app.modules.identity.domain import Principal

router = APIRouter(tags=["Firewalls"])

Origin = Literal["live", "simulated", "demo", "manual"]
Environment = Literal["production", "dr", "uat", "test", "development", "lab"]
Health = Literal["good", "warning", "critical", "unknown"]
PolicyStatus = Literal["in_sync", "out_of_sync", "unknown"]
SupportStatus = Literal["supported", "ending_soon", "extended_only", "ended", "unknown"]
CanView = Annotated[Principal, Depends(require("firewall:view"))]
CanEdit = Annotated[Principal, Depends(require("inventory:edit"))]


class MembershipOut(BaseModel):
    scope_id: uuid.UUID
    name: str
    vsys: str
    policy_status: PolicyStatus


class FirewallOut(BaseModel):
    id: uuid.UUID
    code: str
    serial: str | None
    hostname: str
    vendor: str
    management_ip: str | None
    model: str
    version: str
    support: SupportStatus
    support_ends_on: date | None
    connected: bool | None
    location: str | None
    environment: Environment | None
    owner: str | None
    ha_state: str | None
    policy_status: PolicyStatus
    health: Health
    health_reasons: list[str]
    health_checked_at: datetime | None
    device_groups: list[MembershipOut]
    integration_id: uuid.UUID | None
    integration_name: str | None
    data_origin: Origin
    verification: Literal["verified", "unverified"] | None
    revision: int
    last_seen_at: datetime
    removed_at: datetime | None

    @classmethod
    def fields(cls, f: Firewall) -> dict[str, Any]:
        s = support(f.version, utcnow().date()) if f.vendor == PALO_ALTO else Support("unknown", None)
        same = {n: getattr(f, n) for n in cls.model_fields if hasattr(f, n)}
        return same | {
            "serial": f.external_id,
            "support": s.status,
            "support_ends_on": s.ends_on,
            "integration_name": f.integration.name if f.integration else None,
            "verification": f.integration.verification if f.integration else None,
            "device_groups": [
                MembershipOut(scope_id=m.scope_id, name=m.scope.name, vsys=m.vsys, policy_status=m.policy_status)  # type: ignore[arg-type]
                for m in sorted(f.memberships, key=lambda m: (m.scope.name, m.vsys))
            ],
        }

    @classmethod
    def of(cls, f: Firewall) -> "FirewallOut":
        return cls.model_validate(cls.fields(f))


class PeerOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    hostname: str
    ha_state: str | None


class FirewallDetail(FirewallOut):
    notes: str
    first_seen_at: datetime
    ha_peer: PeerOut | None
    provider_attributes: dict[str, Any]


class SampleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    taken_at: datetime
    management_cpu: float | None
    dataplane_cpu: float | None
    disk_used: float | None
    session_use: float | None
    sessions: int | None
    sessions_max: int | None
    new_sessions_per_second: int | None
    throughput_kbps: int | None


class ScopeOut(BaseModel):
    id: uuid.UUID
    name: str
    kind: Literal["shared", "device_group", "vsys"]
    parent_id: uuid.UUID | None
    integration_id: uuid.UUID
    integration_name: str
    firewall_count: int
    data_origin: Origin
    last_seen_at: datetime


class ReleaseOut(BaseModel):
    release: str
    count: int
    support: SupportStatus
    ends_on: date | None


class SummaryOut(BaseModel):
    total: int
    connected: int
    disconnected: int
    warning: int
    critical: int
    out_of_sync: int
    simulated: int
    releases: list[ReleaseOut]


def _filters(
    q: Annotated[str | None, Query(max_length=100)] = None,
    integration: uuid.UUID | None = None,
    scope: uuid.UUID | None = None,
    state: Literal["disconnected", "not_monitored", "out_of_sync", "good", "warning", "critical", "unknown"]
    | None = None,
    environment: Environment | None = None,
    location: Annotated[str | None, Query(max_length=100)] = None,
    removed: bool = False,
) -> dict[str, Any]:
    return {
        "q": q, "integration": integration, "scope": scope, "state": state, "environment": environment,
        "location": location, "removed": removed,
    }  # fmt: skip


Filters = Annotated[dict[str, Any], Depends(_filters)]


@router.get("/firewalls", summary="List firewalls")
def list_firewalls(
    db: Db, _: CanView, filters: Filters, params: Annotated[PageParams, Depends(page_params)]
) -> Page[FirewallOut]:
    rows, cursor = firewalls.list_firewalls(db, params, **filters)
    return Page(items=[FirewallOut.of(f) for f in rows], next_cursor=cursor)


@router.get("/firewalls/summary", summary="Counts by state and PAN-OS release")
def summary(db: Db, _: CanView) -> SummaryOut:
    return SummaryOut.model_validate(firewalls.summary(db))


_COLUMNS = (
    "Firewall ID", "Firewall Name", "Vendor", "Management IP", "Serial Number", "Location", "Environment",
    "Device Model", "PAN-OS Version", "Vendor Support", "HA Status", "Connection Status", "Health",
    "Configuration Status", "Last Synchronization", "Device Groups", "Owner", "Notes", "System", "Data",
)  # fmt: skip
_CONNECTION = {True: "Connected", False: "Disconnected", None: "Not monitored"}
_CONFIGURATION = {"in_sync": "In sync", "out_of_sync": "Out of sync", "unknown": "Unknown"}


@router.get("/firewalls/export", summary="Download firewalls as Excel or CSV", response_class=Response)
def export(
    db: Db,
    principal: Annotated[Principal, Depends(require("data:export"))],
    _: CanView,
    filters: Filters,
    format: FileFormat = "xlsx",
) -> Response:
    rows = firewalls.export_firewalls(db, **filters)
    check_size(len(rows))
    table = [
        [
            d.code, d.hostname, d.vendor, d.management_ip, d.serial, d.location,
            ENVIRONMENTS.get(d.environment or ""), d.model, d.version, d.support.replace("_", " "), d.ha_state,
            _CONNECTION[d.connected], d.health, _CONFIGURATION[d.policy_status],
            d.last_seen_at if d.integration_id else None, ", ".join(sorted({m.name for m in d.device_groups})),
            d.owner, f.notes, d.integration_name, d.data_origin,
        ]
        for f in rows
        for d in [FirewallOut.of(f)]
    ]  # fmt: skip
    identity.record(
        db, principal, "data.export", resource_type="firewall",
        details={"rows": len(rows), "filters": {k: str(v) for k, v in filters.items() if v}},
    )  # fmt: skip
    db.commit()
    return download("firewalls", _COLUMNS, table, format)


@router.get("/firewalls/locations", summary="Locations in use")
def locations(db: Db, _: CanView) -> list[str]:
    return firewalls.locations(db)


class FirewallCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device: inventory.Device
    metadata: inventory.Metadata


class FirewallEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    metadata: inventory.Metadata
    device: Annotated[inventory.Device | None, Field(description="Only for a firewall added by hand")] = None


@router.post("/firewalls", summary="Add a firewall by hand", status_code=201)
def create(body: FirewallCreate, db: Db, principal: CanEdit) -> FirewallOut:
    return FirewallOut.of(inventory.add(db, principal, body.device, body.metadata))


class ImportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    csv: Annotated[str, Field(min_length=1, max_length=900_000)]
    apply: Annotated[bool, Field(description="False only checks the file")] = False


class LineOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    line: int
    name: str
    action: Literal["add", "update", "unchanged", "error"]
    detail: str


class ImportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    applied: bool
    ignored_columns: list[str]
    lines: list[LineOut]


@router.post("/firewalls/import", summary="Check or import a CSV file")
def import_csv(body: ImportIn, db: Db, principal: CanEdit) -> ImportOut:
    return ImportOut.model_validate(inventory.import_csv(db, principal, body.csv, apply=body.apply))


@router.get("/firewalls/{firewall_id}", summary="One firewall")
def get_firewall(firewall_id: uuid.UUID, db: Db, _: CanView, response: Response) -> FirewallDetail:
    f = firewalls.get_firewall(db, firewall_id)
    response.headers["ETag"] = f'"{f.revision}"'
    peer = firewalls.ha_peer(db, f)
    return FirewallDetail.model_validate(
        FirewallDetail.fields(f) | {"ha_peer": PeerOut.model_validate(peer) if peer else None}
    )


@router.put("/firewalls/{firewall_id}", summary="Edit a firewall (needs If-Match)")
def edit(
    firewall_id: uuid.UUID,
    body: FirewallEdit,
    db: Db,
    principal: CanEdit,
    version: Annotated[int, Depends(expected_version)],
) -> FirewallOut:
    return FirewallOut.of(inventory.edit(db, principal, firewall_id, version, body.metadata, body.device))


@router.delete("/firewalls/{firewall_id}", summary="Remove a firewall that was added by hand", status_code=204)
def remove(firewall_id: uuid.UUID, db: Db, principal: CanEdit) -> None:
    inventory.remove(db, principal, firewall_id)


@router.get("/firewalls/{firewall_id}/health", summary="Health readings over time")
def health(
    firewall_id: uuid.UUID, db: Db, _: CanView, hours: Annotated[int, Query(ge=1, le=168)] = 24
) -> list[SampleOut]:
    samples = firewalls.health_history(db, firewall_id, utcnow() - timedelta(hours=hours))
    return [SampleOut.model_validate(s) for s in samples]


@router.get("/scopes", summary="Device groups and virtual systems")
def scopes(db: Db, _: CanView) -> list[ScopeOut]:
    return [
        ScopeOut(
            id=s.id,
            name=s.name,
            kind=s.kind,
            parent_id=s.parent_id,
            integration_id=s.integration_id,  # type: ignore[arg-type]
            integration_name=name,
            firewall_count=n,
            data_origin=s.data_origin,
            last_seen_at=s.last_seen_at,  # type: ignore[arg-type]
        )
        for s, name, n in firewalls.list_scopes(db)
    ]
