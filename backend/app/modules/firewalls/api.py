import csv
import io
import uuid
from datetime import date, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict

from app.core.db import utcnow
from app.core.pagination import Page, PageParams, page_params
from app.modules.firewalls import application as firewalls
from app.modules.firewalls.domain import support
from app.modules.firewalls.infrastructure import Firewall
from app.modules.identity import application as identity
from app.modules.identity.dependencies import Db, require
from app.modules.identity.domain import Principal

router = APIRouter(tags=["Firewalls"])

Origin = Literal["live", "simulated", "demo"]
Health = Literal["good", "warning", "critical", "unknown"]
PolicyStatus = Literal["in_sync", "out_of_sync", "unknown"]
SupportStatus = Literal["supported", "ending_soon", "extended_only", "ended", "unknown"]
CanView = Annotated[Principal, Depends(require("firewall:view"))]


class MembershipOut(BaseModel):
    scope_id: uuid.UUID
    name: str
    vsys: str
    policy_status: PolicyStatus


class FirewallOut(BaseModel):
    id: uuid.UUID
    serial: str
    hostname: str
    management_ip: str | None
    model: str
    version: str
    support: SupportStatus
    support_ends_on: date | None
    connected: bool
    ha_state: str | None
    policy_status: PolicyStatus
    health: Health
    health_reasons: list[str]
    health_checked_at: datetime | None
    device_groups: list[MembershipOut]
    integration_id: uuid.UUID
    integration_name: str
    data_origin: Origin
    verification: Literal["verified", "unverified"]
    last_seen_at: datetime
    removed_at: datetime | None

    @classmethod
    def fields(cls, f: Firewall) -> dict[str, Any]:
        s = support(f.version, utcnow().date())
        same = {n: getattr(f, n) for n in cls.model_fields if hasattr(f, n)}
        return same | {
            "serial": f.external_id,
            "support": s.status,
            "support_ends_on": s.ends_on,
            "integration_name": f.integration.name,
            "verification": f.integration.verification,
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
    kind: Literal["device_group", "vsys"]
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
    warning: int
    critical: int
    out_of_sync: int
    simulated: int
    releases: list[ReleaseOut]


def _filters(
    q: Annotated[str | None, Query(max_length=100)] = None,
    integration: uuid.UUID | None = None,
    scope: uuid.UUID | None = None,
    state: Literal["disconnected", "out_of_sync", "good", "warning", "critical", "unknown"] | None = None,
    removed: bool = False,
) -> dict[str, Any]:
    return {"q": q, "integration": integration, "scope": scope, "state": state, "removed": removed}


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
    "hostname", "serial", "management_ip", "model", "version", "support", "connected", "ha_state", "policy_status",
    "health", "device_groups", "integration_name", "data_origin", "last_seen_at",
)  # fmt: skip


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    # A spreadsheet runs text that starts like a formula. A leading quote keeps it text.
    return f"'{text}" if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@router.get("/firewalls/export", summary="Download firewalls as CSV", response_class=Response)
def export(
    db: Db, principal: Annotated[Principal, Depends(require("data:export"))], _: CanView, filters: Filters
) -> Response:
    rows = firewalls.export_firewalls(db, **filters)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(_COLUMNS)
    for f in rows:
        d = FirewallOut.of(f)
        values = d.model_dump() | {"device_groups": "; ".join(m.name for m in d.device_groups)}
        writer.writerow(_cell(values[c]) for c in _COLUMNS)
    identity.record(
        db, principal, "data.export", resource_type="firewall",
        details={"rows": len(rows), "filters": {k: str(v) for k, v in filters.items() if v}},
    )  # fmt: skip
    db.commit()
    return Response(
        "\ufeff" + out.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="firewalls-{utcnow():%Y%m%d-%H%M}.csv"'},
    )


@router.get("/firewalls/{firewall_id}", summary="One firewall")
def get_firewall(firewall_id: uuid.UUID, db: Db, _: CanView) -> FirewallDetail:
    f = firewalls.get_firewall(db, firewall_id)
    peer = firewalls.ha_peer(db, f)
    return FirewallDetail.model_validate(
        FirewallDetail.fields(f) | {"ha_peer": PeerOut.model_validate(peer) if peer else None}
    )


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
