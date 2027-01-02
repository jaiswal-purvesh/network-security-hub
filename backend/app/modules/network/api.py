import base64
import binascii
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.core.config import get_settings
from app.core.errors import PermissionDenied, Unprocessable
from app.modules.identity.dependencies import Db, require
from app.modules.identity.domain import Principal
from app.modules.network import application as network
from app.modules.network.infrastructure import NetworkSegment
from app.modules.tickets.rules import parse_rule
from app.modules.validation import application as validation

router = APIRouter(tags=["Network"])
CanView = Annotated[Principal, Depends(require("network:view"))]
CanManage = Annotated[Principal, Depends(require("network:manage"))]
Cloud = Literal["azure", "aws", "oci", "gcp", "on_premises"]
Origin = Literal["live", "simulated"]


def _unlimited(principal: Principal) -> None:
    if principal.limited:
        raise PermissionDenied("The network map covers all device groups, and your access is limited to some of them.")


class SegmentRow(BaseModel):
    id: uuid.UUID
    name: str
    cloud: Cloud
    account: str
    region: str
    environment: str | None
    data_origin: Origin
    source: str
    read_at: datetime
    added_by: str
    subnets: int
    routes: int
    filters: int

    @classmethod
    def facts(cls, s: NetworkSegment) -> dict[str, Any]:
        fields = {f: getattr(s, f) for f in ("id", "name", "cloud", "account", "region", "environment", "data_origin",
                                             "source", "read_at")}  # fmt: skip
        return fields | {"added_by": s.added_by.display_name if s.added_by else ""}

    @classmethod
    def of(cls, s: NetworkSegment) -> "SegmentRow":
        return cls(**cls.facts(s), subnets=len(s.subnets), routes=len(s.routes), filters=len(s.filters))


class SubnetOut(BaseModel):
    name: str
    cidr: str
    table: str
    filter: str
    environment: str
    application: str
    system: str


class RouteOut(BaseModel):
    table: str
    prefix: str
    kind: str
    target: str


class FilterOut(BaseModel):
    filter: str
    direction: Literal["in", "out"]
    action: Literal["allow", "deny"]
    priority: int | None
    sources: list[str]
    destinations: list[str]
    services: list[str]
    name: str


class SegmentOut(BaseModel):
    id: uuid.UUID
    name: str
    cloud: Cloud
    account: str
    region: str
    environment: str | None
    data_origin: Origin
    source: str
    read_at: datetime
    added_by: str
    subnets: list[SubnetOut]
    routes: list[RouteOut]
    filters: list[FilterOut]


@router.get("/network/segments", summary="The networks on the map")
def segments(db: Db, principal: CanView) -> list[SegmentRow]:
    _unlimited(principal)
    return [SegmentRow.of(s) for s in network.segments(db)]


@router.get("/network/segments/{segment_id}", summary="One network with its subnets, routes and filters")
def segment(segment_id: uuid.UUID, db: Db, principal: CanView) -> SegmentOut:
    _unlimited(principal)
    s = network.segment(db, segment_id)
    return SegmentOut.model_validate(
        SegmentRow.facts(s) | {"subnets": s.subnets, "routes": s.routes, "filters": s.filters}
    )


@router.delete("/network/segments/{segment_id}", summary="Delete a network from the map", status_code=204)
def delete(segment_id: uuid.UUID, db: Db, principal: CanManage) -> None:
    _unlimited(principal)
    validation.mark(db, origin=network.delete(db, principal, segment_id))
    db.commit()


class InterfaceOut(BaseModel):
    name: str
    zone: str
    address: str


class FirewallRouteOut(BaseModel):
    prefix: str
    next_hop: str
    interface: str


class FirewallNetworkOut(BaseModel):
    firewall_id: uuid.UUID
    hostname: str
    data_origin: Literal["live", "simulated", "demo"]
    read_at: datetime | None
    error: str | None
    interfaces: list[InterfaceOut]
    routes: list[FirewallRouteOut]


@router.get("/network/firewalls", summary="Interfaces and routes of the firewalls")
def firewalls(db: Db, _: CanView) -> list[FirewallNetworkOut]:
    return [
        FirewallNetworkOut.model_validate(
            {
                "firewall_id": n.firewall_id, "hostname": n.firewall.hostname, "data_origin": n.firewall.data_origin,
                "read_at": n.read_at, "error": n.error, "interfaces": n.interfaces, "routes": n.routes,
            }
        )
        for n in network.firewall_networks(db)
    ]  # fmt: skip


@router.get("/network/template", summary="The empty Excel file for the network map")
def template(_: CanManage) -> Response:
    return Response(
        network.template(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="network-map.xlsx"'},
    )


class MapFileIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, Field(min_length=1, max_length=200)]
    content: Annotated[str, Field(max_length=2_800_000)]  # base64
    # Dummy data for the simulated tickets. Not possible in production.
    simulated: bool = False
    # Without this, the file is only checked.
    save: bool = False


class SegmentPreview(BaseModel):
    name: str
    cloud: Cloud
    subnets: int
    routes: int
    filters: int


class MapFileOut(BaseModel):
    saved: bool
    networks: list[SegmentPreview]
    problems: list[str]


@router.post("/network/import", summary="Check a file with networks, and save it when asked to")
def import_file(body: MapFileIn, db: Db, principal: CanManage) -> MapFileOut:
    _unlimited(principal)
    try:
        content = base64.b64decode(body.content, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise Unprocessable("The file did not arrive complete.") from exc
    if body.save:
        found = network.import_file(db, principal, body.name, content, simulated=body.simulated)
        if not found.problems:
            validation.mark(db, origin="simulated" if body.simulated else "live")
            db.commit()
    else:
        found = network.read_file(content)
    return MapFileOut(
        saved=body.save and not found.problems,
        problems=found.problems,
        networks=[
            SegmentPreview.model_validate(
                {"name": s.name, "cloud": s.cloud, "subnets": len(s.subnets), "routes": len(s.routes),
                 "filters": len(s.filters)}
            )
            for s in found.segments
        ],
    )  # fmt: skip


class NetworkOptions(BaseModel):
    dummy_data: bool


@router.get("/network/options", summary="What this installation allows")
def options(_: CanView) -> NetworkOptions:
    return NetworkOptions(dummy_data=not get_settings().is_production)


class HopOut(BaseModel):
    kind: str
    title: str
    detail: str
    source: str
    state: str
    gateway: str


class GatewayOut(BaseModel):
    id: str
    name: str
    entry: str
    entry_zone: str
    exit: str
    exit_zone: str
    nat: list[str]
    route: str
    entry_guessed: bool


class PlaceOut(BaseModel):
    """Empty when the address is not on the map."""

    cloud: str = ""
    network: str = ""
    subnet: str = ""
    cidr: str = ""
    environment: str = ""
    application: str = ""
    system: str = ""
    filter: str = ""
    zone: str = ""


class PathOut(BaseModel):
    source: str
    destination: str
    status: Literal["complete", "none", "unknown"]
    reason: str
    hops: list[HopOut]
    gateways: list[GatewayOut]
    source_place: PlaceOut
    destination_place: PlaceOut
    symmetric: bool | None
    return_reason: str


class PathIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
    destination: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
    service: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
    data_origin: Origin = "live"


@router.post("/network/path", summary="Find the path between two addresses. Nothing is saved")
def find(body: PathIn, db: Db, principal: CanView) -> list[PathOut]:
    _unlimited(principal)
    # Read exactly as in a ticket, so both give the same answer.
    fields = {"source_ip": body.source, "destination_ip": body.destination, "destination_port": body.service}
    rule = parse_rule([{"name": k, "label": "", "value": v} for k, v in fields.items()], {})
    if rule.problems:
        raise Unprocessable(". ".join(rule.problems) + ".")
    if len(rule.sources) != 1 or len(rule.destinations) != 1 or not rule.services:
        raise Unprocessable("Write one source address, one destination address, and a port such as TCP/443.")
    found = network.find(db, body.data_origin, rule.sources[0], rule.destinations[0], rule.services)
    return [PathOut.model_validate(network.describe(p)) for p in found]
