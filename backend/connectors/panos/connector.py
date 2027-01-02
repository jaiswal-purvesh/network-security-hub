"""Panorama and standalone PAN-OS firewalls, turned into the common model.

Element names follow Palo Alto's documentation and pan-os-python. They have not been checked against
a live system yet, which is why integrations start as Unverified.
"""

import re
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from typing import Any, Literal
from xml.etree.ElementTree import Element

from connectors.contracts import (
    ConnectorError,
    HealthReading,
    Inventory,
    NetworkReading,
    NormalizedFirewall,
    NormalizedScope,
    NormalizedTemplate,
    Policy,
    RuleHits,
    ScopeMembership,
    SystemInfo,
    UnexpectedAnswer,
)
from connectors.panos import network
from connectors.panos import policy as parsing
from connectors.panos.client import PanosClient

SYSTEM_INFO = "<show><system><info></info></system></show>"
HA_STATE = "<show><high-availability><state></state></high-availability></show>"
DEVICES = "<show><devices><all></all></devices></show>"
DEVICE_GROUPS = "<show><devicegroups></devicegroups></show>"
HIERARCHY = "<show><dg-hierarchy></dg-hierarchy></show>"
SESSIONS = "<show><session><info></info></session></show>"
RESOURCES = "<show><system><resources></resources></system></show>"
DISK = "<show><system><disk-space></disk-space></system></show>"
DATAPLANE = "<show><running><resource-monitor><minute><last>1</last></minute></resource-monitor></running></show>"

DEVICE = "/config/devices/entry[@name='localhost.localdomain']"
SHARED = "shared"
SECTIONS = ("address", "address-group", "service", "service-group")
# Asked of the firewall itself. Panorama's own answer for all rules says only used or unused, without numbers.
RULE_HITS = (
    "<show><rule-hit-count><vsys><vsys-name><entry name='{vsys}'><rule-base><entry name='{kind}'><rules><all></all>"
    "</rules></entry></rule-base></entry></vsys-name></vsys></rule-hit-count></show>"
)

# Fields with a column of their own; the rest goes to provider_attributes.
_MAPPED = {"serial", "hostname", "ip-address", "model", "sw-version", "connected", "ha", "vsys"}
# Log volumes are meant to fill up, so only these count as disk health.
_WATCHED_MOUNTS = {"/", "/opt/pancfg", "/opt/panrepo"}


def _text(node: Element | None, path: str) -> str | None:
    value = node.findtext(path) if node is not None else None
    return value.strip() or None if value else None


def _number(node: Element, path: str) -> int | None:
    value = _text(node, path)
    return int(value) if value and value.isdigit() else None


def _system(result: Element) -> SystemInfo:
    s = result.find("system")
    serial, version = _text(s, "serial"), _text(s, "sw-version")
    if s is None or not serial or not version:
        raise UnexpectedAnswer("The system information is incomplete.")
    return SystemInfo(_text(s, "hostname") or serial, _text(s, "model") or "Unknown", serial, version)


def _extras(node: Element) -> dict[str, Any]:
    return {c.tag: c.text.strip() for c in node if c.tag not in _MAPPED and len(c) == 0 and c.text and c.text.strip()}


def _policy_status(text: str | None) -> Literal["in_sync", "out_of_sync", "unknown"]:
    value = (text or "").lower()
    if value == "in sync":
        return "in_sync"
    return "out_of_sync" if value.startswith("out of sync") else "unknown"


class _Base:
    def __init__(self, client: PanosClient, close: Any = None):
        self._client = client
        self._close = close

    def close(self) -> None:
        if self._close:
            self._close()

    def _health(self, target: str | None) -> HealthReading:
        sessions = self._client.show(SESSIONS, target=target)
        return HealthReading(
            management_cpu=parse_management_cpu(self._client.show(RESOURCES, target=target).text or ""),
            dataplane_cpu=parse_dataplane_cpu(self._client.show(DATAPLANE, target=target)),
            disk_used=parse_disk(self._client.show(DISK, target=target).text or ""),
            sessions=_number(sessions, "num-active"),
            sessions_max=_number(sessions, "num-max"),
            new_sessions_per_second=_number(sessions, "cps"),
            throughput_kbps=_number(sessions, "kbps"),
        )

    def _rule_hits(self, target: str | None, vsys: str) -> list[RuleHits]:
        found: list[RuleHits] = []
        for kind in parsing.KINDS:
            answer = self._client.show(RULE_HITS.format(vsys=quoted(vsys), kind=kind), target=target)
            for rule in answer.iterfind("rule-hit-count/vsys/entry/rule-base/entry/rules/entry"):
                count, last = _number(rule, "hit-count"), _number(rule, "last-hit-timestamp")
                if count is not None:
                    when = datetime.fromtimestamp(last, UTC) if last else None
                    starts = [_number(rule, f"{what}-timestamp") or 0 for what in ("rule-creation", "last-reset")]
                    since = datetime.fromtimestamp(max(starts), UTC) if max(starts) else None
                    found.append(RuleHits(kind, rule.get("name") or "", count, when, since))
        return found

    def _shared(self, rulebases: tuple[str, ...]) -> Element:
        """Asked for part by part: the rest of the shared configuration can hold secrets the Hub has no use for."""
        shared = Element("shared")
        for part in (*rulebases, *SECTIONS):
            node = self._client.read_config(f"/config/shared/{part}")
            if node is not None:
                shared.append(node)
        return shared


class PanoramaConnector(_Base):
    def check(self) -> SystemInfo:
        info = _system(self._client.show(SYSTEM_INFO))
        if "panorama" not in info.model.lower() and not info.model.upper().startswith("M-"):
            raise ConnectorError(
                f"This is a {info.model} firewall, not a Panorama. Register it as a standalone firewall."
            )
        state = self._client.show(HA_STATE).findtext("local-info/state") or ""
        if "passive" in state.lower():
            # The passive peer can report other dates and connection states than the active one.
            raise ConnectorError("This is the passive Panorama of a pair. Register the active one.")
        return info

    def inventory(self) -> Inventory:
        system = self.check()
        parents = dict(_walk(self._client.show(HIERARCHY).find("dg-hierarchy")))
        groups = self._client.show(DEVICE_GROUPS)
        memberships: dict[str, list[ScopeMembership]] = {}
        for group in groups.iterfind("devicegroups/entry"):
            name = group.get("name") or ""
            parents.setdefault(name, None)
            for device in group.iterfind("devices/entry"):
                serial = device.get("name") or _text(device, "serial") or ""
                shared = _text(device, "shared-policy-status")
                # A firewall without virtual systems lists none and counts as vsys1.
                systems = {
                    v.get("name") or "vsys1": _text(v, "shared-policy-status") for v in device.iterfind("vsys/entry")
                }
                for vsys, own in (systems or {"vsys1": None}).items():
                    member = ScopeMembership(name, vsys, _policy_status(shared or own))
                    memberships.setdefault(serial, []).append(member)
        devices = self._client.show(DEVICES).find("devices")
        if devices is None:
            raise UnexpectedAnswer("The list of managed firewalls is missing.")
        return Inventory(
            system=system,
            firewalls=[_managed(d, tuple(memberships.get(_serial(d), ()))) for d in devices.iterfind("entry")],
            scopes=[
                NormalizedScope(SHARED, "Shared", "shared"),
                *(NormalizedScope(n, n, "device_group", p or SHARED) for n, p in parents.items()),
            ],
        )

    def policy(self, scopes: Sequence[NormalizedScope]) -> Policy:
        parts = {SHARED: self._shared(("pre-rulebase", "post-rulebase"))}
        for scope in scopes:
            if scope.kind == "device_group":
                path = f"{DEVICE}/device-group/entry[@name='{quoted(scope.name)}']"
                node = self._client.read_config(path)
                if node is not None:
                    parts[scope.external_id] = node
        return parsing.policy(parts, self._templates())

    def _templates(self) -> list[NormalizedTemplate]:
        # Names only: a template holds the network settings of the firewalls, including secrets.
        names = self._client.read_names(f"{DEVICE}/template")
        stacks = self._client.read_config(f"{DEVICE}/template-stack")
        found = [
            NormalizedTemplate(
                name=stack.get("name") or "",
                kind="template_stack",
                members=parsing.members(stack, "templates"),
                firewalls=tuple(d.get("name") or "" for d in stack.iterfind("devices/entry")),
                description=_text(stack, "description") or "",
            )
            for stack in (stacks if stacks is not None else ())
        ]
        return found + [NormalizedTemplate(n, "template") for n in names]

    def rule_hits(self, firewall_external_id: str, vsys: str) -> list[RuleHits]:
        return self._rule_hits(firewall_external_id, vsys)

    def network(self, firewall_external_id: str) -> NetworkReading:
        return network.read(self._client, firewall_external_id)

    def health(self, firewall_external_id: str) -> HealthReading:
        return self._health(firewall_external_id)


class StandaloneConnector(_Base):
    def check(self) -> SystemInfo:
        info = _system(self._client.show(SYSTEM_INFO))
        if "panorama" in info.model.lower() or info.model.upper().startswith("M-"):
            raise ConnectorError("This is a Panorama. Register it with the type Palo Alto Panorama.")
        return info

    def inventory(self) -> Inventory:
        node = self._client.show(SYSTEM_INFO).find("system")
        system = self.check()
        ha = self._client.show(HA_STATE)
        systems = ["vsys1"]
        if _text(node, "multi-vsys") == "on":
            systems = self._client.read_names(f"{DEVICE}/vsys") or systems
        firewall = NormalizedFirewall(
            external_id=system.serial,
            hostname=system.hostname,
            management_ip=_text(node, "ip-address"),
            model=system.model,
            version=system.version,
            connected=True,
            ha_state=_text(ha, "group/local-info/state"),
            ha_peer_external_id=_text(ha, "group/peer-info/serial-num"),
            memberships=tuple(ScopeMembership(v, v) for v in systems),
            provider_attributes=_extras(node) if node is not None else {},
        )
        scopes = [NormalizedScope(SHARED, "Shared", "shared")]
        scopes += [NormalizedScope(v, v, "vsys", SHARED) for v in systems]
        return Inventory(system, [firewall], scopes)

    def policy(self, scopes: Sequence[NormalizedScope]) -> Policy:
        parts = {SHARED: self._shared(())}
        for scope in scopes:
            if scope.kind == "vsys":
                node = self._client.read_config(f"{DEVICE}/vsys/entry[@name='{quoted(scope.name)}']")
                if node is not None:
                    parts[scope.external_id] = node
        return parsing.policy(parts, [])

    def rule_hits(self, firewall_external_id: str, vsys: str) -> list[RuleHits]:
        return self._rule_hits(None, vsys)

    def network(self, firewall_external_id: str) -> NetworkReading:
        return network.read(self._client, None)

    def health(self, firewall_external_id: str) -> HealthReading:
        return self._health(None)


def quoted(name: str) -> str:
    """Names go into commands and paths. PAN-OS allows none of these characters, so one is a wrong answer."""
    if not name or any(c in name for c in "'\"<>&"):
        raise UnexpectedAnswer("A name from the system contains characters that are not allowed.")
    return name


def _serial(device: Element) -> str:
    serial = _text(device, "serial") or device.get("name")
    if not serial:
        raise UnexpectedAnswer("A managed firewall has no serial number.")
    return serial


def _managed(device: Element, memberships: tuple[ScopeMembership, ...]) -> NormalizedFirewall:
    serial = _serial(device)
    return NormalizedFirewall(
        external_id=serial,
        hostname=_text(device, "hostname") or serial,  # empty until the firewall first connects
        management_ip=_text(device, "ip-address"),
        model=_text(device, "model") or "Unknown",
        version=_text(device, "sw-version") or "Unknown",
        connected=_text(device, "connected") == "yes",
        ha_state=_text(device, "ha/state"),
        ha_peer_external_id=_text(device, "ha/peer/serial"),
        memberships=memberships,
        provider_attributes=_extras(device),
    )


def _walk(node: Element | None, parent: str | None = None) -> Iterator[tuple[str, str | None]]:
    for group in node.findall("dg") if node is not None else ():
        name = group.get("name") or ""
        yield name, parent
        yield from _walk(group, name)


def parse_management_cpu(top: str) -> float | None:
    """The busy share from the summary line of `top`, in its old and new formats."""
    match = re.search(r"cpu\(s\):.*?([\d.]+)\s*%?\s*id", top, re.IGNORECASE)
    return round(100 - float(match.group(1)), 1) if match else None


def parse_dataplane_cpu(result: Element) -> float | None:
    """Mean load of all cores in the last minute. The newest value comes first."""
    loads = []
    for value in result.iterfind("resource-monitor/data-processors//minute/cpu-load-average/entry/value"):
        newest = (value.text or "").split(",")[0].strip()
        if newest.replace(".", "", 1).isdigit():
            loads.append(float(newest))
    return round(sum(loads) / len(loads), 1) if loads else None


def parse_disk(df: str) -> float | None:
    used = [
        float(parts[4].rstrip("%"))
        for line in df.splitlines()
        if len(parts := line.split()) >= 6 and parts[5] in _WATCHED_MOUNTS and parts[4].rstrip("%").isdigit()
    ]
    return max(used) if used else None
