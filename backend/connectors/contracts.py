"""What every firewall connector delivers. No database, no web framework, no vendor names."""

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal, Protocol


class ConnectorError(Exception):
    """A failure with a message that is safe to show to a user."""

    # Whether trying again later can help. A refused key is never retried: it could lock the account.
    temporary = False


class AuthenticationFailed(ConnectorError): ...


class AccessDenied(AuthenticationFailed):
    """Signed in, but this one thing is not allowed."""


class Unreachable(ConnectorError):
    temporary = True


class UnexpectedAnswer(ConnectorError):
    temporary = True


@dataclass(frozen=True)
class SystemInfo:
    hostname: str
    model: str
    serial: str
    version: str


@dataclass(frozen=True)
class NormalizedScope:
    """The place a rule lives: a device group, a virtual system, or Shared above all device groups."""

    external_id: str
    name: str
    kind: Literal["shared", "device_group", "vsys"]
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


ObjectKind = Literal["address", "address_group", "service", "service_group"]
RuleKind = Literal["security", "nat"]


@dataclass(frozen=True)
class NormalizedObject:
    scope_external_id: str
    kind: ObjectKind
    name: str
    value: str  # "10.1.0.0/16", "tcp/443", or a dynamic group's filter; empty for a static group
    value_type: str  # ip-netmask, ip-range, ip-wildcard, fqdn, port, static, dynamic
    members: tuple[str, ...] = ()
    description: str = ""
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class NormalizedRule:
    scope_external_id: str
    kind: RuleKind
    rulebase: Literal["pre", "local", "post"]
    position: int  # from 1, inside its scope, kind and rulebase
    name: str
    uuid: str | None
    rule_type: str
    source_zones: tuple[str, ...]
    sources: tuple[str, ...]
    destination_zones: tuple[str, ...]
    destinations: tuple[str, ...]
    applications: tuple[str, ...]
    services: tuple[str, ...]
    action: str | None  # None for a NAT rule
    security_profile: str | None
    enabled: bool
    description: str = ""
    tags: tuple[str, ...] = ()
    negate_source: bool = False
    negate_destination: bool = False
    # Serial numbers the rule is limited to, or excluded from when target_negate is set.
    targets: tuple[str, ...] = ()
    target_negate: bool = False
    translated_sources: tuple[str, ...] = ()
    translated_destinations: tuple[str, ...] = ()
    translated_port: str | None = None
    provider_attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class NormalizedTemplate:
    name: str
    kind: Literal["template", "template_stack"]
    members: tuple[str, ...] = ()  # the templates of a stack, highest priority first
    firewalls: tuple[str, ...] = ()  # serial numbers
    description: str = ""


@dataclass(frozen=True)
class Policy:
    rules: Sequence[NormalizedRule]
    objects: Sequence[NormalizedObject]
    templates: Sequence[NormalizedTemplate]
    document: bytes  # the rules and objects as the vendor sent them, and nothing else


@dataclass(frozen=True)
class RuleHits:
    kind: RuleKind
    rule_name: str
    count: int
    last_hit_at: datetime | None
    # Since when the counter counts: the later of the rule's creation and its last reset. None when not reported.
    counting_since: datetime | None = None


@dataclass(frozen=True)
class NormalizedInterface:
    name: str
    zone: str
    address: str  # with the prefix length
    router: str
    vsys: str


@dataclass(frozen=True)
class NormalizedRoute:
    prefix: str
    next_hop: str  # empty when directly connected
    interface: str
    router: str


@dataclass(frozen=True)
class NetworkReading:
    interfaces: tuple[NormalizedInterface, ...]
    routes: tuple[NormalizedRoute, ...]


class FirewallConnector(Protocol):
    """Reading only. Writing is a separate contract, below."""

    def check(self) -> SystemInfo: ...
    def inventory(self) -> Inventory: ...
    def health(self, firewall_external_id: str) -> HealthReading: ...
    def policy(self, scopes: Sequence[NormalizedScope]) -> Policy: ...
    def rule_hits(self, firewall_external_id: str, vsys: str) -> list[RuleHits]: ...
    def network(self, firewall_external_id: str) -> NetworkReading: ...
    def close(self) -> None: ...


@dataclass(frozen=True)
class Operation:
    """One step of a change. `text` says the same for people."""

    action: Literal["set", "edit", "delete", "move"]
    xpath: str
    text: str
    element: str = ""
    where: str = ""  # move: top, bottom, before, after
    dst: str = ""


@dataclass(frozen=True)
class DeviceResult:
    serial: str
    succeeded: bool
    message: str = ""


@dataclass(frozen=True)
class JobState:
    job_id: str
    finished: bool
    succeeded: bool
    progress: str = ""
    messages: tuple[str, ...] = ()
    devices: tuple[DeviceResult, ...] = ()


class PolicyWriter(Protocol):
    """Only the executor gets one."""

    def check(self) -> SystemInfo: ...
    def pending_changes(self) -> list[str]: ...
    def lock(self, comment: str) -> None: ...
    def unlock(self) -> None: ...
    def apply(self, op: Operation) -> None: ...
    def candidate(self, xpath: str) -> Any: ...
    def revert(self, device_group: str) -> None: ...
    def validate(self) -> str: ...
    def commit(self, description: str) -> str: ...
    def push(self, device_group: str, description: str) -> str: ...
    def job(self, job_id: str) -> JobState: ...
