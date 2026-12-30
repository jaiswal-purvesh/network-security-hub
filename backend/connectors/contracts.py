"""What every firewall connector delivers. No database, no web framework, no vendor names."""

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol


class ConnectorError(Exception):
    """A failure with a message that is safe to show to a user."""


class AuthenticationFailed(ConnectorError): ...


class Unreachable(ConnectorError): ...


class UnexpectedAnswer(ConnectorError): ...


@dataclass(frozen=True)
class SystemInfo:
    hostname: str
    model: str
    serial: str
    version: str


@dataclass(frozen=True)
class NormalizedScope:
    """The place a rule lives: a device group or a virtual system."""

    external_id: str
    name: str
    kind: Literal["device_group", "vsys"]
    parent_external_id: str | None = None


@dataclass(frozen=True)
class ScopeMembership:
    scope_external_id: str
    vsys: str
    policy_status: Literal["in_sync", "out_of_sync", "unknown"] = "unknown"


@dataclass(frozen=True)
class NormalizedFirewall:
    external_id: str  # the serial number
    hostname: str
    management_ip: str | None
    model: str
    version: str
    connected: bool
    ha_state: str | None = None
    ha_peer_external_id: str | None = None
    memberships: tuple[ScopeMembership, ...] = ()
    # Every field the common model has no column for. Nothing the vendor sent is thrown away.
    provider_attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Inventory:
    system: SystemInfo
    firewalls: Sequence[NormalizedFirewall]
    scopes: Sequence[NormalizedScope]


@dataclass(frozen=True)
class HealthReading:
    management_cpu: float | None = None
    dataplane_cpu: float | None = None
    disk_used: float | None = None
    sessions: int | None = None
    sessions_max: int | None = None
    new_sessions_per_second: int | None = None
    throughput_kbps: int | None = None


class FirewallConnector(Protocol):
    """Reading only. Writing is a separate contract that exists from Phase 7."""

    def check(self) -> SystemInfo: ...
    def inventory(self) -> Inventory: ...
    def health(self, firewall_external_id: str) -> HealthReading: ...
    def close(self) -> None: ...
