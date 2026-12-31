"""Turning names in rules into addresses and ports, so a search for an address finds the rules that match it.

Pure functions. Addresses are numbers: IPv4 sits at ::ffff:0:0/96, so both families share one line.
A range is (first, after last). None means without limit.
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network

from connectors.contracts import NormalizedObject, ObjectKind

Range = tuple[int | None, int | None]
EVERYTHING: list[Range] = [(None, None)]
PROTOCOLS = {"tcp": 0, "udp": 1, "sctp": 2}
_PORTS = 65_536
_V4 = 0xFFFF << 32
# PAN-OS has these without listing them in its configuration.
_PREDEFINED = {"service-http": "tcp/80,8080", "service-https": "tcp/443"}


def merge(ranges: Iterable[Range]) -> list[Range]:
    """Sorted, without overlaps or gaps of nothing."""
    low, high = float("-inf"), float("inf")
    ordered = sorted((low if a is None else a, high if b is None else b) for a, b in ranges)
    result: list[tuple[float, float]] = []
    for start, end in ordered:
        if result and start <= result[-1][1]:
            result[-1] = (result[-1][0], max(result[-1][1], end))
        else:
            result.append((start, end))
    return [(None if a == low else int(a), None if b == high else int(b)) for a, b in result]


def complement(ranges: Sequence[Range]) -> list[Range]:
    """Everything outside the ranges. They must come from merge()."""
    result: list[Range] = []
    start: int | None = None
    open_start = True
    for a, b in ranges:
        if a is not None and (open_start or start is not None):
            result.append((None if open_start else start, a))
        open_start = False
        start = b
        if b is None:
            return result
    return [*result, (None if open_start else start, None)]


def _number(ip: IPv4Address | IPv6Address) -> int:
    return int(ip) + (_V4 if ip.version == 4 else 0)


@lru_cache(maxsize=200_000)
def address_range(text: str) -> Range | None:
    """10.1.2.3, 10.1.0.0/16 or 10.1.2.3-10.1.2.9. None for anything else."""
    try:
        if "-" in text:
            first, last = (ip_address(p.strip()) for p in text.split("-", 1))
            if first.version != last.version or _number(first) > _number(last):
                return None
            return _number(first), _number(last) + 1
        network = ip_network(text.strip(), strict=False)
    except ValueError:
        return None
    return _number(network[0]), _number(network[-1]) + 1


def port_ranges(text: str) -> list[Range] | None:
    """tcp/443, udp/53,123, tcp/8000-8100. Without a protocol it means every protocol. None when not valid."""
    match = re.fullmatch(r"\s*(?:(tcp|udp|sctp)\s*/\s*)?([\d,\s-]+)", text.lower())
    if not match:
        return None
    result: list[Range] = []
    for part in match[2].split(","):
        ends = re.fullmatch(r"\s*(\d{1,5})\s*(?:-\s*(\d{1,5}))?\s*", part)
        if not ends:
            return None
        first, last = int(ends[1]), int(ends[2] or ends[1])
        if first > last or last >= _PORTS:
            return None
        for name in (match[1],) if match[1] else PROTOCOLS:
            base = PROTOCOLS[name] * _PORTS
            result.append((base + first, base + last + 1))
    return merge(result)


@dataclass(frozen=True)
class Resolved:
    ranges: list[Range]
    unresolved: tuple[str, ...]  # names without a fixed address: FQDN, dynamic group, external list, region


class Resolver:
    """Looks names up the way PAN-OS does: first in the rule's own scope, then in each scope above it."""

    def __init__(self, objects: Iterable[NormalizedObject], parents: Mapping[str, str | None]):
        self._objects = {(o.scope_external_id, o.kind, o.name): o for o in objects}
        self._parents = parents
        self._seen: dict[tuple[str, str, str], tuple[list[Range], frozenset[str]]] = {}

    def _find(self, scope: str, kinds: tuple[ObjectKind, ...], name: str) -> NormalizedObject | None:
        place: str | None = scope
        visited = set()
        while place is not None and place not in visited:
            visited.add(place)
            for kind in kinds:
                if found := self._objects.get((place, kind, name)):
                    return found
            place = self._parents.get(place)
        return None

    def _one(self, scope: str, side: str, name: str, path: frozenset[str]) -> tuple[list[Range], frozenset[str]]:
        key = (scope, side, name)
        if key in self._seen:
            return self._seen[key]
        if name in path:  # a group that contains itself adds nothing
            return [], frozenset()
        unknown: tuple[list[Range], frozenset[str]] = ([], frozenset((name,)))
        kinds: tuple[ObjectKind, ...] = (
            ("address", "address_group") if side == "address" else ("service", "service_group")
        )
        found = self._find(scope, kinds, name)
        if found is None:
            if side == "address":
                literal = address_range(name)
                ranges = [literal] if literal else None
            else:
                ranges = port_ranges(_PREDEFINED[name]) if name in _PREDEFINED else None
            result = (ranges, frozenset[str]()) if ranges else unknown
        elif found.value_type == "static":
            # Members are looked up from the rule's scope again, so a local object with the same name wins.
            inside = [self._one(scope, side, m, path | {name}) for m in found.members]
            result = (
                merge(r for ranges, _ in inside for r in ranges),
                frozenset(n for _, names in inside for n in names),
            )
        elif side == "address":
            fixed = address_range(found.value) if found.value_type in ("ip-netmask", "ip-range") else None
            result = ([fixed], frozenset[str]()) if fixed else unknown
        else:
            ports = [p for part in found.value.split(", ") if part for p in port_ranges(part) or ()]
            result = (merge(ports), frozenset[str]()) if ports else unknown
        # Inside a group that contains itself, the answer depends on the way in.
        if not path or found is None or found.value_type != "static":
            self._seen[key] = result
        return result

    def _all(self, scope: str, side: str, names: Sequence[str]) -> Resolved:
        if "any" in names:
            return Resolved(EVERYTHING, ())
        parts = [self._one(scope, side, n, frozenset()) for n in names]
        return Resolved(
            merge(r for ranges, _ in parts for r in ranges),
            tuple(sorted({n for _, unknown in parts for n in unknown})),
        )

    def addresses(self, scope: str, names: Sequence[str], *, negate: bool = False) -> Resolved:
        found = self._all(scope, "address", names)
        return Resolved(complement(found.ranges), found.unresolved) if negate else found

    def ports(self, scope: str, names: Sequence[str]) -> Resolved:
        # The ports of application-default depend on App-ID content that the configuration does not hold.
        return self._all(scope, "service", names)


def gained_hits(before: Mapping[str, int], after: Mapping[str, int], pairs: Mapping[str, str]) -> int:
    """New hits between two readings. A counter that went down was reset, so its whole value is new."""
    groups: dict[str, int] = {}
    for serial, count in after.items():
        if serial in before:
            pair = min(serial, pairs.get(serial, serial))
            groups[pair] = max(groups.get(pair, 0), count - before[serial] if count >= before[serial] else count)
    return sum(groups.values())


def total_hits(readings: Mapping[str, tuple[int, str | None]], pairs: Mapping[str, str]) -> tuple[int, str | None]:
    """Hits of a rule over its firewalls, and the latest hit.

    `readings` is keyed by serial number. The members of a high-availability pair count once, with the
    higher number: Palo Alto does not document whether peers share their counters.
    """
    groups: dict[str, int] = {}
    for serial, (count, _) in readings.items():
        pair = min(serial, pairs.get(serial, serial))
        groups[pair] = max(groups.get(pair, 0), count)
    last = max((when for _, when in readings.values() if when), default=None)
    return sum(groups.values()), last
