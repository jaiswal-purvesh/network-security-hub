import socket
import uuid
from datetime import datetime
from ipaddress import ip_address
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Sequence,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.config import Settings
from app.core.db import Base, UuidPk
from app.core.vault import read_secret
from app.modules.firewalls.domain import ENVIRONMENTS
from app.modules.integrations.infrastructure import Integration
from connectors.contracts import ConnectorError, FirewallConnector, PolicyWriter, Unreachable
from connectors.panos.client import PanosClient, tls_context
from connectors.panos.connector import PanoramaConnector, StandaloneConnector

PALO_ALTO = "Palo Alto Networks"


class InventoryColumns:
    """Shared by every record that comes from a connected system."""

    data_origin: Mapped[str] = mapped_column(String(20))
    provider_attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # Set when the system no longer reports the item. The record and its history stay.
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Scope(UuidPk, InventoryColumns, Base):
    __tablename__ = "scopes"
    __table_args__ = (
        UniqueConstraint("integration_id", "external_id"),
        CheckConstraint("kind IN ('shared', 'device_group', 'vsys')", name="kind"),
        CheckConstraint("data_origin IN ('live', 'simulated', 'demo')", name="data_origin"),
    )

    integration_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("integrations.id", ondelete="CASCADE"))
    external_id: Mapped[str] = mapped_column(String(255))
    name: Mapped[str] = mapped_column(String(255))
    kind: Mapped[str] = mapped_column(String(20))
    parent_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("scopes.id", ondelete="SET NULL"), index=True)

    integration: Mapped[Integration] = relationship(viewonly=True)


class Firewall(UuidPk, InventoryColumns, Base):
    __tablename__ = "firewalls"
    __table_args__ = (
        UniqueConstraint("integration_id", "external_id"),
        CheckConstraint("health IN ('good', 'warning', 'critical', 'unknown')", name="health"),
        CheckConstraint("policy_status IN ('in_sync', 'out_of_sync', 'unknown')", name="policy_status"),
        CheckConstraint("data_origin IN ('live', 'simulated', 'demo', 'manual')", name="data_origin"),
        CheckConstraint("(integration_id IS NULL) = (data_origin = 'manual')", name="manual_without_integration"),
        CheckConstraint(f"environment IN ({', '.join(repr(e) for e in ENVIRONMENTS)})", name="environment"),
        Index("ix_firewalls_hostname_id", "hostname", "id"),
        # A serial number belongs to one firewall that was added by hand.
        Index(
            "uq_firewalls_manual_external_id", "external_id",
            unique=True, postgresql_where=text("integration_id IS NULL"),
        ),
    )  # fmt: skip

    number: Mapped[int] = mapped_column(Sequence("firewall_number"), server_default=text("nextval('firewall_number')"))
    # None for a firewall that was added by hand and that no connected system reports.
    integration_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("integrations.id", ondelete="CASCADE"))
    external_id: Mapped[str | None] = mapped_column(String(100))
    vendor: Mapped[str] = mapped_column(String(100), default=PALO_ALTO, server_default=PALO_ALTO)
    # Sorted by plain character order, so pages follow the index and never skip a row.
    hostname: Mapped[str] = mapped_column(String(255, collation="C"))
    management_ip: Mapped[str | None] = mapped_column(String(45))
    model: Mapped[str] = mapped_column(String(100))
    version: Mapped[str] = mapped_column(String(50))
    connected: Mapped[bool | None]  # None when nothing checks it
    ha_state: Mapped[str | None] = mapped_column(String(50))
    ha_peer_external_id: Mapped[str | None] = mapped_column(String(100))
    policy_status: Mapped[str] = mapped_column(String(20), default="unknown")
    health: Mapped[str] = mapped_column(String(20), default="unknown", server_default="unknown")
    health_reasons: Mapped[list[str]] = mapped_column(JSONB, default=list, server_default="[]")
    health_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Kept by people in the Hub. A synchronisation never touches these.
    location: Mapped[str | None] = mapped_column(String(100), index=True)
    environment: Mapped[str | None] = mapped_column(String(20), index=True)
    owner: Mapped[str | None] = mapped_column(String(200))
    notes: Mapped[str] = mapped_column(Text, default="", server_default="")
    revision: Mapped[int] = mapped_column(default=1, server_default="1")  # `version` is the PAN-OS version

    integration: Mapped[Integration | None] = relationship(lazy="joined")
    memberships: Mapped[list["FirewallScope"]] = relationship(cascade="all, delete-orphan", lazy="selectin")

    @property
    def code(self) -> str:
        return f"FW-{self.number:04}"


class FirewallScope(UuidPk, Base):
    __tablename__ = "firewall_scopes"
    __table_args__ = (UniqueConstraint("firewall_id", "scope_id", "vsys"),)

    firewall_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("firewalls.id", ondelete="CASCADE"))
    scope_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scopes.id", ondelete="CASCADE"), index=True)
    vsys: Mapped[str] = mapped_column(String(50))
    policy_status: Mapped[str] = mapped_column(String(20))

    scope: Mapped[Scope] = relationship(lazy="joined")


class HealthSample(UuidPk, Base):
    __tablename__ = "health_samples"
    __table_args__ = (Index("ix_health_samples_firewall_taken", "firewall_id", "taken_at"),)

    firewall_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("firewalls.id", ondelete="CASCADE"))
    taken_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    management_cpu: Mapped[float | None] = mapped_column(Float)
    dataplane_cpu: Mapped[float | None] = mapped_column(Float)
    disk_used: Mapped[float | None] = mapped_column(Float)
    session_use: Mapped[float | None] = mapped_column(Float)
    sessions: Mapped[int | None]
    sessions_max: Mapped[int | None]
    new_sessions_per_second: Mapped[int | None]
    throughput_kbps: Mapped[int | None]


# -- connectors

_CONNECTORS: dict[str, type[PanoramaConnector | StandaloneConnector]] = {
    "panorama": PanoramaConnector,
    "panos": StandaloneConnector,
}
SIMULATOR_KEY = "simulator-key"  # not a secret: the simulator is open to anyone who can reach it


def open_connector(settings: Settings, row: Integration) -> FirewallConnector:
    """The only place where an integration turns into a connection."""
    if row.type not in _CONNECTORS or not row.base_url:
        raise ConnectorError("There is no connector for this integration yet.")
    if row.data_origin == "simulated":
        if settings.is_production or not settings.simulator_url:
            raise ConnectorError("The simulator is not available in this installation.")
        if not row.base_url.startswith(settings.simulator_url.rstrip("/") + "/"):
            raise ConnectorError("This simulated integration does not point at the simulator.")
        key, http = SIMULATOR_KEY, httpx.Client(timeout=30)
    else:
        reference = row.credential("read")
        if reference is None:
            raise ConnectorError("Add the location of a read-only credential first.")
        _refuse_internal_address(row.base_url)
        key = read_secret(settings, reference.vault_name, reference.secret_name)
        http = httpx.Client(timeout=httpx.Timeout(60, connect=10), verify=tls_context(row.ca_certificate))
    return _CONNECTORS[row.type](PanosClient(row.base_url, key, http), close=http.close)


def open_writer(settings: Settings, row: Integration) -> tuple[PolicyWriter, FirewallConnector]:
    """A connection that can change a Panorama, and one that only reads it. For the executor alone."""
    if not settings.executor:
        raise ConnectorError("Only the executor process may change a firewall.")
    if row.type != "panorama" or not row.base_url:
        raise ConnectorError("Only a Panorama can be changed from the Hub.")
    # Imported late, so no other process even loads it.
    from connectors.panos.client import WritingClient
    from connectors.panos.writer import PanoramaWriter

    if row.data_origin == "simulated":
        reader = open_connector(settings, row)
        return PanoramaWriter(
            WritingClient(row.base_url, SIMULATOR_KEY, httpx.Client(timeout=30)), "hub-changes"
        ), reader
    if not settings.changes_live_writes:
        raise ConnectorError("Changes to real systems are switched off on the server.")
    reference = row.credential("write")
    if reference is None:
        raise ConnectorError("The integration has no credential for changes.")
    _refuse_internal_address(row.base_url)
    key = read_secret(settings, reference.vault_name, reference.secret_name)
    http = httpx.Client(timeout=httpx.Timeout(120, connect=10), verify=tls_context(row.ca_certificate))
    client = WritingClient(row.base_url, key, http)
    # Reading with the same account: the executor has no access to the other credential.
    return PanoramaWriter(client, reference.account_name or ""), PanoramaConnector(client, close=http.close)


def _refuse_internal_address(url: str) -> None:
    """The name was checked when it was entered. DNS may answer differently today."""
    parts = urlsplit(url)
    try:
        found = {a[4][0] for a in socket.getaddrinfo(parts.hostname, parts.port or 443, type=socket.SOCK_STREAM)}
    except OSError as exc:
        raise Unreachable("The host name cannot be found.") from exc
    for address in found:
        ip = ip_address(str(address).split("%")[0])
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ConnectorError("The host name leads to an address that is not allowed.")
