"""Firewall inventory: synchronisation, health and queries."""

import re
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import Select, delete, exists, func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.core.config import get_settings
from app.core.db import utcnow
from app.core.errors import NotFound
from app.core.pagination import PageParams, paginate
from app.modules.access import application as access
from app.modules.firewalls.domain import judge, session_use, support
from app.modules.firewalls.infrastructure import (
    PALO_ALTO,
    Firewall,
    FirewallScope,
    HealthSample,
    Scope,
    open_connector,
)
from app.modules.identity import application as identity
from app.modules.identity.infrastructure import User
from app.modules.integrations import application as integrations
from app.modules.integrations.infrastructure import Integration
from app.modules.notifications import application as notifications
from connectors.contracts import (
    AuthenticationFailed,
    ConnectorError,
    FirewallConnector,
    HealthReading,
    Inventory,
    NormalizedFirewall,
    SystemInfo,
)

log = structlog.get_logger(__name__)
_PARALLEL_READINGS = 5  # gentle on Panorama, which relays every one of them


# -- work for the background worker


def test_connection(db: Session, integration_id: uuid.UUID) -> dict[str, Any]:
    connector = open_connector(get_settings(), integrations.get(db, integration_id))
    db.commit()  # do not hold a transaction open while waiting for the network
    try:
        info = connector.check()
    finally:
        connector.close()
    detail = _describe(info)
    integrations.set_outcome(db, integration_id, error=None, detail=detail)
    return {"system": detail}


def _describe(info: SystemInfo) -> str:
    return f"{info.hostname}, {info.model}, PAN-OS {info.version}"


def sync(db: Session, integration_id: uuid.UUID) -> dict[str, Any]:
    """Read everything first, then write in one transaction. A failed read changes nothing."""
    row = integrations.get(db, integration_id)
    origin = row.data_origin
    connector = open_connector(get_settings(), row)
    db.commit()
    try:
        inventory = connector.inventory()
        readings = _read_health(connector, [f.external_id for f in inventory.firewalls if f.connected])
    finally:
        connector.close()
    result = _store(db, integration_id, origin, inventory)
    _store_health(db, integration_id, readings)
    system = inventory.system
    integrations.set_outcome(
        db,
        integration_id,
        error=None,
        detail=_describe(system),
    )
    db.commit()
    return result | {"health_failed": sum(r is None for r in readings.values())}


def _read_health(connector: FirewallConnector, serials: list[str]) -> dict[str, HealthReading | None]:
    def read(serial: str) -> HealthReading | None:
        try:
            return connector.health(serial)
        except AuthenticationFailed:
            raise
        except ConnectorError as exc:
            log.warning("health_reading_failed", firewall=serial, reason=str(exc))
            return None

    with ThreadPoolExecutor(_PARALLEL_READINGS) as pool:
        return dict(zip(serials, pool.map(read, serials), strict=True))


def poll_health(db: Session) -> None:
    for integration_id in [i.id for i in integrations.ready_to_sync(db)]:
        serials = [
            serial
            for serial in db.scalars(
                select(Firewall.external_id).where(
                    Firewall.integration_id == integration_id,
                    Firewall.connected.is_(True),
                    Firewall.removed_at.is_(None),
                )
            )
            if serial
        ]
        if not serials:
            continue
        try:
            connector = open_connector(get_settings(), integrations.get(db, integration_id))
            db.commit()
            try:
                readings = _read_health(connector, serials)
            finally:
                connector.close()
            _store_health(db, integration_id, readings)
            db.commit()
        except Exception as exc:
            # One system that fails must not stop the others. The next synchronisation reports it.
            db.rollback()
            log.warning("health_round_failed", integration_id=str(integration_id), error=type(exc).__name__)


def _store(db: Session, integration_id: uuid.UUID, origin: str, inventory: Inventory) -> dict[str, Any]:
    now = utcnow()
    count: Counter[str] = Counter()

    known_scopes = {s.external_id: s for s in db.scalars(select(Scope).where(Scope.integration_id == integration_id))}
    scopes: dict[str, Scope] = {}
    for item in inventory.scopes:
        scope = known_scopes.get(item.external_id)
        if scope is None:
            scope = Scope(
                id=uuid.uuid4(), integration_id=integration_id, external_id=item.external_id, data_origin=origin
            )
            db.add(scope)
        scope.name, scope.kind, scope.last_seen_at, scope.removed_at = item.name, item.kind, now, None
        scopes[item.external_id] = scope
    db.flush()
    for item in inventory.scopes:
        parent = scopes.get(item.parent_external_id) if item.parent_external_id else None
        scopes[item.external_id].parent_id = parent.id if parent else None

    known = {
        f.external_id: f
        for f in db.scalars(
            select(Firewall)
            .where(Firewall.integration_id == integration_id)
            .options(selectinload(Firewall.memberships))
        )
    }
    # A firewall that someone added by hand before its system was connected keeps its record and details.
    by_hand = {
        f.external_id: f
        for f in db.scalars(
            select(Firewall)
            .where(
                Firewall.integration_id.is_(None),
                Firewall.removed_at.is_(None),
                Firewall.external_id.in_([u.external_id for u in inventory.firewalls if u.external_id not in known]),
            )
            .options(selectinload(Firewall.memberships))
        )
    }
    lost: list[Firewall] = []
    for unit in inventory.firewalls:
        firewall = known.get(unit.external_id)
        if firewall is None and (firewall := by_hand.get(unit.external_id)):
            firewall.integration_id, firewall.data_origin, firewall.vendor = integration_id, origin, PALO_ALTO
            count["changed"] += 1
        elif firewall is None:
            firewall = Firewall(
                id=uuid.uuid4(), integration_id=integration_id, external_id=unit.external_id, data_origin=origin,
                vendor=PALO_ALTO, revision=1,
            )  # fmt: skip
            db.add(firewall)
            count["added"] += 1
        else:
            if firewall.connected and not unit.connected:
                lost.append(firewall)
            if firewall.removed_at or _differs(firewall, unit):
                count["changed"] += 1
        _apply(firewall, unit, scopes)
        firewall.last_seen_at, firewall.removed_at = now, None
        if not unit.connected:
            firewall.health, firewall.health_reasons = "unknown", ["Not connected"]
    seen = {f.external_id for f in inventory.firewalls}
    for serial, firewall in known.items():
        if serial not in seen and firewall.removed_at is None:
            firewall.removed_at = now
            count["removed"] += 1
    for external_id, scope in known_scopes.items():
        if external_id not in scopes and scope.removed_at is None:
            scope.removed_at = now
    db.flush()
    _tell(db, lost, "lost its connection")
    return {
        "firewalls": len(inventory.firewalls), "device_groups": sum(s.kind == "device_group" for s in inventory.scopes),
        "added": count["added"], "changed": count["changed"], "removed": count["removed"],
    }  # fmt: skip


_FIELDS = (
    "hostname", "management_ip", "model", "version", "connected", "ha_state", "ha_peer_external_id",
)  # fmt: skip


def _differs(firewall: Firewall, item: NormalizedFirewall) -> bool:
    before = {(m.scope.external_id, m.vsys, m.policy_status) for m in firewall.memberships}
    after = {(m.scope_external_id, m.vsys, m.policy_status) for m in item.memberships}
    return before != after or any(getattr(firewall, f) != getattr(item, f) for f in _FIELDS)


def _apply(firewall: Firewall, item: NormalizedFirewall, scopes: dict[str, Scope]) -> None:
    for f in _FIELDS:
        setattr(firewall, f, getattr(item, f))
    firewall.provider_attributes = item.provider_attributes
    statuses = {m.policy_status for m in item.memberships}
    firewall.policy_status = next((s for s in ("out_of_sync", "in_sync") if s in statuses), "unknown")
    current = {(m.scope_id, m.vsys): m for m in firewall.memberships}
    wanted = {(scopes[m.scope_external_id].id, m.vsys): m for m in item.memberships if m.scope_external_id in scopes}
    for key in current.keys() - wanted.keys():
        firewall.memberships.remove(current[key])
    for key, m in wanted.items():
        if key in current:
            current[key].policy_status = m.policy_status
        else:
            firewall.memberships.append(
                FirewallScope(scope=scopes[m.scope_external_id], vsys=m.vsys, policy_status=m.policy_status)
            )


def _store_health(db: Session, integration_id: uuid.UUID, readings: dict[str, HealthReading | None]) -> None:
    now = utcnow()
    rows = db.scalars(
        select(Firewall).where(Firewall.integration_id == integration_id, Firewall.external_id.in_(readings))
    )
    newly_critical = []
    for firewall in rows:
        reading = readings[firewall.external_id or ""]
        before = firewall.health
        firewall.health_checked_at = now
        if reading is None:
            firewall.health, firewall.health_reasons = "unknown", ["No reading could be taken"]
            continue
        firewall.health, firewall.health_reasons = judge(reading)
        if firewall.health == "critical" and before != "critical":
            newly_critical.append(firewall)
        db.add(
            HealthSample(
                firewall_id=firewall.id,
                taken_at=now,
                management_cpu=reading.management_cpu,
                dataplane_cpu=reading.dataplane_cpu,
                disk_used=reading.disk_used,
                session_use=session_use(reading),
                sessions=reading.sessions,
                sessions_max=reading.sessions_max,
                new_sessions_per_second=reading.new_sessions_per_second,
                throughput_kbps=reading.throughput_kbps,
            )
        )
    db.flush()
    _tell(db, newly_critical, "is in a critical state")


def _tell(db: Session, firewalls: list[Firewall], what: str) -> None:
    """Once per change, never again while the state lasts."""
    ids = identity.ids_with_role(db, "firewall_engineer") if firewalls else []
    users = list(db.scalars(select(User).where(User.id.in_(ids))))
    for f in firewalls:
        engineers = [u.id for u in users if access.sees_firewall(db, u, f.id)]
        label = " (simulated)" if f.data_origin != "live" else ""
        notifications.notify(
            db, engineers, title=f"{f.hostname}{label} {what}", body=", ".join(f.health_reasons),
            severity="critical", link=f"/firewalls/{f.id}",
        )  # fmt: skip


def purge_health(db: Session, days: int) -> int:
    cutoff = utcnow() - timedelta(days=days)
    return db.execute(delete(HealthSample).where(HealthSample.taken_at < cutoff)).rowcount  # type: ignore[attr-defined]


# -- queries


_SEARCHED = (
    Firewall.hostname, Firewall.external_id, Firewall.management_ip, Firewall.model, Firewall.version,
    Firewall.vendor, Firewall.location, Firewall.owner,
)  # fmt: skip


def _filtered(
    *,
    q: str | None = None,
    integration: uuid.UUID | None = None,
    scope: uuid.UUID | None = None,
    state: str | None = None,
    environment: str | None = None,
    location: str | None = None,
    removed: bool = False,
) -> Select[Any]:
    stmt = select(Firewall)
    stmt = stmt.where(Firewall.removed_at.is_not(None) if removed else Firewall.removed_at.is_(None))
    if q:
        code = re.fullmatch(r"fw-?0*(\d{1,9})", q.strip().lower())
        named = or_(*(c.icontains(q, autoescape=True) for c in _SEARCHED))
        stmt = stmt.where(or_(named, Firewall.number == int(code[1])) if code else named)
    if environment:
        stmt = stmt.where(Firewall.environment == environment)
    if location:
        stmt = stmt.where(Firewall.location == location)
    if integration:
        stmt = stmt.where(Firewall.integration_id == integration)
    if scope:
        stmt = stmt.where(exists().where(FirewallScope.firewall_id == Firewall.id, FirewallScope.scope_id == scope))
    if state == "disconnected":
        stmt = stmt.where(Firewall.connected.is_(False))
    elif state == "out_of_sync":
        stmt = stmt.where(Firewall.policy_status == "out_of_sync")
    elif state == "not_monitored":
        stmt = stmt.where(Firewall.connected.is_(None))
    elif state:
        stmt = stmt.where(Firewall.health == state)
    return stmt


def list_firewalls(db: Session, params: PageParams, **filters: Any) -> Any:
    return paginate(db, _filtered(**filters), params, Firewall.hostname, Firewall.id, ascending=True)


def export_firewalls(db: Session, **filters: Any) -> list[Firewall]:
    return list(db.scalars(_filtered(**filters).order_by(Firewall.hostname, Firewall.id)).unique())


def get_firewall(db: Session, firewall_id: uuid.UUID) -> Firewall:
    row = db.get(Firewall, firewall_id)
    if row is None:
        raise NotFound("This firewall does not exist.")
    return row


def ha_peer(db: Session, firewall: Firewall) -> Firewall | None:
    if not firewall.ha_peer_external_id:
        return None
    return db.scalar(
        select(Firewall).where(
            Firewall.integration_id == firewall.integration_id, Firewall.external_id == firewall.ha_peer_external_id
        )
    )


def health_history(db: Session, firewall_id: uuid.UUID, since: datetime) -> list[HealthSample]:
    get_firewall(db, firewall_id)
    return list(
        db.scalars(
            select(HealthSample)
            .where(HealthSample.firewall_id == firewall_id, HealthSample.taken_at >= since)
            .order_by(HealthSample.taken_at)
        )
    )


def list_scopes(db: Session) -> list[tuple[Scope, str, int]]:
    counts = (
        select(FirewallScope.scope_id, func.count(FirewallScope.firewall_id.distinct()).label("n"))
        .join(Firewall, Firewall.id == FirewallScope.firewall_id)
        .where(Firewall.removed_at.is_(None))
        .group_by(FirewallScope.scope_id)
        .subquery()
    )
    rows = db.execute(
        select(Scope, Integration.name, func.coalesce(counts.c.n, 0))
        .join(Integration, Integration.id == Scope.integration_id)
        .outerjoin(counts, counts.c.scope_id == Scope.id)
        .where(Scope.removed_at.is_(None))
        .order_by(Integration.name, Scope.name)
    )
    return [(r[0], r[1], r[2]) for r in rows]


def summary(db: Session) -> dict[str, Any]:
    rows = db.execute(
        select(
            Firewall.connected,
            Firewall.health,
            Firewall.policy_status,
            Firewall.version,
            Firewall.data_origin,
            Firewall.vendor,
        ).where(Firewall.removed_at.is_(None))
    ).all()
    today = utcnow().date()
    releases = Counter(".".join(r.version.split(".")[:2]) for r in rows if r.vendor == PALO_ALTO)
    return {
        "total": len(rows),
        "connected": sum(r.connected is True for r in rows),
        "disconnected": sum(r.connected is False for r in rows),
        "warning": sum(r.health == "warning" for r in rows),
        "critical": sum(r.health == "critical" for r in rows),
        "out_of_sync": sum(r.policy_status == "out_of_sync" for r in rows),
        "simulated": sum(r.data_origin in ("simulated", "demo") for r in rows),
        "releases": [
            {"release": v, "count": n, "support": (s := support(v, today)).status, "ends_on": s.ends_on}
            for v, n in sorted(releases.items(), key=lambda x: [int(p) if p.isdigit() else -1 for p in x[0].split(".")])
        ],
    }


def search(db: Session, q: str, limit: int) -> list[Firewall]:
    stmt = _filtered(q=q).order_by(Firewall.hostname).limit(limit)
    return list(db.scalars(stmt).unique())


def locations(db: Session) -> list[str]:
    stmt = select(Firewall.location).where(Firewall.location.is_not(None), Firewall.removed_at.is_(None))
    return [x for x in db.scalars(stmt.distinct().order_by(Firewall.location)) if x]
