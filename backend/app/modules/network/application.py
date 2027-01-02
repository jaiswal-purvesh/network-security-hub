"""The network map: from files and from the firewalls themselves, and put together for finding a path."""

import hashlib
import io
import json
import uuid
from collections import defaultdict
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Any

import structlog
import xlsxwriter
from sqlalchemy import Text, cast, select
from sqlalchemy.orm import Session

from app.core import spreadsheet
from app.core.config import get_settings
from app.core.db import utcnow
from app.core.errors import NotFound, Unprocessable
from app.modules.assessment.application import ranges_from_text
from app.modules.firewalls.infrastructure import Firewall, open_connector
from app.modules.identity import application as identity
from app.modules.identity.domain import Principal
from app.modules.integrations import application as integrations
from app.modules.network import path
from app.modules.network.domain import HELP, SHEETS, ParsedMap, parse
from app.modules.network.infrastructure import FirewallNetwork, NetworkSegment
from app.modules.policies.application import Where
from app.modules.policies.domain import Range, Resolver
from app.modules.policies.infrastructure import PolicyObject, PolicyRule
from connectors.contracts import AuthenticationFailed, ConnectorError, NetworkReading, NormalizedObject

log = structlog.get_logger(__name__)
_PARALLEL_READINGS = 5
_V4 = 0xFFFF << 32


# -- files


def read_file(content: bytes) -> ParsedMap:
    if len(content) > spreadsheet.MAX_BYTES:
        raise Unprocessable("The file is larger than 2 MB.")
    return parse(spreadsheet.read(content))


def import_file(db: Session, principal: Principal, name: str, content: bytes, *, simulated: bool) -> ParsedMap:
    """All or nothing: with one mistake in the file, the map stays as it is."""
    if simulated and get_settings().is_production:
        raise Unprocessable("Dummy data is not possible in this installation.")
    found = read_file(content)
    if found.problems:
        return found
    origin, now = "simulated" if simulated else "live", utcnow()
    known = {
        s.name.lower(): s
        for s in db.scalars(select(NetworkSegment).where(NetworkSegment.data_origin == origin).with_for_update(of=NetworkSegment))  # noqa: E501
    }  # fmt: skip
    for item in found.segments:
        row = known.get(item.name.lower())
        if row is None:
            row = NetworkSegment(id=uuid.uuid4(), data_origin=origin)
            db.add(row)
        for key, value in asdict(item).items():
            setattr(row, key, value)
        row.source, row.read_at, row.added_by_id = f"File {name}"[:250], now, principal.user_id
    identity.record(
        db, principal, "network.import", resource_type="network",
        details={"file": name, "networks": [s.name for s in found.segments][:50], "data": origin},
    )  # fmt: skip
    db.commit()
    return found


def segments(db: Session) -> list[NetworkSegment]:
    return list(db.scalars(select(NetworkSegment).order_by(NetworkSegment.name, NetworkSegment.data_origin)))


def segment(db: Session, segment_id: uuid.UUID) -> NetworkSegment:
    row = db.get(NetworkSegment, segment_id)
    if row is None:
        raise NotFound("This network does not exist.")
    return row


def delete(db: Session, principal: Principal, segment_id: uuid.UUID) -> str:
    row = segment(db, segment_id)
    origin = row.data_origin
    identity.record(
        db, principal, "network.delete", resource_type="network", resource_id=row.id, details={"network": row.name}
    )
    db.delete(row)
    db.commit()
    return origin


# -- firewalls


def read_firewalls(db: Session, integration_id: uuid.UUID) -> dict[str, Any]:
    """Interfaces and routes of every connected firewall. One that does not answer keeps its last reading."""
    row = integrations.get(db, integration_id)
    wanted = {
        f.external_id: f.id
        for f in db.scalars(
            select(Firewall).where(
                Firewall.integration_id == integration_id, Firewall.removed_at.is_(None), Firewall.connected.is_(True)
            )
        )
        if f.external_id
    }
    connector = open_connector(get_settings(), row)
    db.commit()

    def read(serial: str) -> NetworkReading | str:
        try:
            return connector.network(serial)
        except AuthenticationFailed:
            # The account may not run this command. That says nothing about the rest of the synchronisation.
            return "The account may not read the routes."
        except ConnectorError as exc:
            log.warning("network_reading_failed", firewall=serial, reason=str(exc))
            return str(exc)

    try:
        with ThreadPoolExecutor(_PARALLEL_READINGS) as pool:
            readings = dict(zip(wanted, pool.map(read, wanted), strict=True))
    finally:
        connector.close()
    known = {n.firewall_id: n for n in db.scalars(select(FirewallNetwork))}
    now, failed, changed = utcnow(), 0, False
    for serial, reading in readings.items():
        saved = known.get(wanted[serial])
        if saved is None:
            saved = FirewallNetwork(firewall_id=wanted[serial], interfaces=[], routes=[], digest="")
            db.add(saved)
        saved.tried_at = now
        if isinstance(reading, str):
            saved.error = reading[:500]
            failed += 1
            continue
        interfaces, routes = [asdict(i) for i in reading.interfaces], [asdict(r) for r in reading.routes]
        mark = hashlib.sha256(json.dumps([interfaces, routes], sort_keys=True).encode()).hexdigest()
        # A firewall that could not be read before counts as well: its results said so.
        changed = changed or saved.digest != mark or saved.error is not None or saved.read_at is None
        if saved.digest != mark:
            saved.interfaces, saved.routes, saved.digest = interfaces, routes, mark
        saved.read_at, saved.error = now, None
    db.commit()
    return {"routes_failed": failed, "routes_changed": changed}


def firewall_networks(db: Session) -> list[FirewallNetwork]:
    stmt = select(FirewallNetwork).join(Firewall, Firewall.id == FirewallNetwork.firewall_id)
    return list(db.scalars(stmt.where(Firewall.removed_at.is_(None)).order_by(Firewall.hostname)).unique())


# -- putting it together


@dataclass
class Loaded:
    map: path.NetworkMap
    firewalls: dict[str, list[Firewall]] = field(default_factory=dict)  # gateway id -> its members
    where: Where | None = None
    oldest: datetime | None = None


def load(db: Session, origin: str, where: Where | None = None) -> Loaded:
    """Live and simulated data never meet: a real ticket must not be judged by dummy routes."""
    where = where or Where.load(db)
    found = [
        path.Segment(
            id=str(s.id), name=s.name, cloud=s.cloud, account=s.account, region=s.region,
            environment=s.environment or "", source=s.source, read_at=s.read_at,
            subnets=tuple(path.Subnet(**n) for n in s.subnets), routes=tuple(path.Route(**r) for r in s.routes),
            filters=tuple(
                path.FilterRule(**_tuples(f)) for f in s.filters
            ),
        )
        for s in db.scalars(select(NetworkSegment).where(NetworkSegment.data_origin == origin).order_by(NetworkSegment.name))  # noqa: E501
    ]  # fmt: skip
    units = list(
        db.scalars(
            select(Firewall)
            .where(Firewall.data_origin == origin, Firewall.removed_at.is_(None))
            .order_by(Firewall.hostname)
        ).unique()
    )
    networks = {n.firewall_id: n for n in db.scalars(select(FirewallNetwork)).unique()}
    nat = _nat_rules(db, origin, where)
    gateways, members = [], {}
    for pair in _pairs(units):
        # The active member carries the traffic. Its peer has the same configuration, but not always the same routes.
        main = min(pair, key=lambda f: (not networks.get(f.id), "active" not in (f.ha_state or "active"), f.hostname))
        network = networks.get(main.id)
        gateway_id = str(main.id)
        members[gateway_id] = pair
        gateways.append(
            path.Gateway(
                id=gateway_id, name=" and ".join(f.hostname for f in pair),
                names=tuple(n for f in pair for n in (f.hostname, f.external_id or "") if n),
                interfaces=tuple(path.Interface(**i) for i in network.interfaces) if network else (),
                routes=tuple(path.FirewallRoute(**r) for r in network.routes) if network else (),
                nat=tuple(nat.get(main.id, ())), read_at=network.read_at if network else None,
                unread=_why(main, network) if not network or network.read_at is None else "",
            )
        )  # fmt: skip
    return Loaded(path.NetworkMap(tuple(found), tuple(gateways)), members, where)


def find(db: Session, origin: str, source: str, destination: str, services: list[str]) -> list[path.Path]:
    return path.trace(load(db, origin).map, source, destination, services)


def template() -> bytes:
    """The empty file, with the columns and what belongs in them."""
    out = io.BytesIO()
    book = xlsxwriter.Workbook(out, {"in_memory": True})
    head, wrap = book.add_format({"bold": True, "bottom": 1}), book.add_format({"text_wrap": True, "valign": "top"})
    for title, columns in SHEETS.items():
        page = book.add_worksheet(title)
        for i, column in enumerate(columns):
            page.write_string(0, i, column, head)
            page.set_column(i, i, max(len(column) + 4, 16))
        page.freeze_panes(1, 0)
    page = book.add_worksheet("Help")
    page.set_column(0, 0, 18)
    page.set_column(1, 1, 100)
    page.write_string(0, 0, "Sheet or column", head)
    page.write_string(0, 1, "What to write. A star marks what must be filled in.", head)
    for i, (name, text) in enumerate(HELP, start=1):
        page.write_string(i, 0, name, wrap)
        page.write_string(i, 1, text, wrap)
    book.close()
    return out.getvalue()


def _tuples(line: dict[str, Any]) -> dict[str, Any]:
    return {k: tuple(v) if isinstance(v, list) else v for k, v in line.items()}


def _why(firewall: Firewall, network: FirewallNetwork | None) -> str:
    if not firewall.connected:
        return "It is not connected."
    return (network.error if network else None) or "They come with the next synchronisation."


def _pairs(units: Iterable[Firewall]) -> list[list[Firewall]]:
    by_serial = {(f.integration_id, f.external_id): f for f in units}
    result: list[list[Firewall]] = []
    done: set[uuid.UUID] = set()
    for f in by_serial.values():
        if f.id in done:
            continue
        peer = by_serial.get((f.integration_id, f.ha_peer_external_id)) if f.ha_peer_external_id else None
        pair = [f, peer] if peer is not None and peer.id not in done and peer.id != f.id else [f]
        done.update(x.id for x in pair)
        result.append(pair)
    return result


def _nat_rules(db: Session, origin: str, where: Where) -> dict[uuid.UUID, list[path.Nat]]:
    r = PolicyRule
    rows = db.execute(
        select(r, cast(r.source_ranges, Text), cast(r.destination_ranges, Text), cast(r.port_ranges, Text))
        .where(r.kind == "nat", r.enabled.is_(True), r.removed_at.is_(None), r.data_origin == origin)
        .order_by(r.sort_key)
    ).unique()
    resolvers: dict[uuid.UUID, Resolver] = {}
    result: dict[uuid.UUID, list[path.Nat]] = defaultdict(list)
    for rule, source, destination, ports in rows:
        to, fixed = ", ".join(rule.translated_destinations), None
        if rule.translated_destinations:
            resolver = resolvers.get(rule.integration_id) or _resolver(db, rule.integration_id, where)
            resolvers[rule.integration_id] = resolver
            answer = resolver.addresses(str(rule.scope_id), rule.translated_destinations)
            if len(answer.ranges) == 1 and not answer.unresolved and (host := _host(answer.ranges[0])):
                to, fixed = host, answer.ranges[0]
        item = path.Nat(
            name=rule.name, sources=ranges_from_text(source), destinations=ranges_from_text(destination),
            ports=ranges_from_text(ports), source_zones=frozenset(rule.source_zones),
            destination_zones=frozenset(rule.destination_zones),
            unclear=bool(rule.unresolved_addresses or rule.negate_source or rule.negate_destination),
            translated_source=", ".join(rule.translated_sources), translated_destination=to, destination_range=fixed,
        )  # fmt: skip
        for f in where.firewalls(rule):
            result[f.id].append(item)
    return result


def _resolver(db: Session, integration_id: uuid.UUID, where: Where) -> Resolver:
    objects = [
        NormalizedObject(str(o.scope_id), o.kind, o.name, o.value, o.value_type, tuple(o.members))  # type: ignore[arg-type]
        for o in db.scalars(
            select(PolicyObject).where(PolicyObject.integration_id == integration_id, PolicyObject.removed_at.is_(None))
        ).unique()
    ]
    return Resolver(objects, {str(k): str(s.parent_id) if s.parent_id else None for k, s in where.scopes.items()})


def _host(r: Range) -> str | None:
    if r[0] is None or r[1] is None or r[1] - r[0] != 1:
        return None
    return str(IPv4Address(r[0] - _V4) if _V4 <= r[0] < _V4 + (1 << 32) else IPv6Address(r[0]))


# -- for people and for the record


_GATEWAY = ("id", "name", "entry", "entry_zone", "exit", "exit_zone", "nat", "route", "entry_guessed")


def describe(p: path.Path) -> dict[str, Any]:
    """For the database. The time of a reading is left out of hops that did not change otherwise."""
    return {
        "source": p.source, "destination": p.destination, "status": p.status, "reason": p.reason,
        "hops": [
            {"kind": h.kind, "title": h.title, "detail": h.detail, "source": h.source,
             "state": h.facts.get("state", ""), "gateway": h.facts.get("id", "") if h.kind == "firewall" else ""}
            for h in p.hops
        ],
        "gateways": [{k: g[k] for k in _GATEWAY} for g in p.gateways],
        "source_place": p.source_place, "destination_place": p.destination_place,
        "symmetric": p.symmetric, "return_reason": p.return_reason,
    }  # fmt: skip
