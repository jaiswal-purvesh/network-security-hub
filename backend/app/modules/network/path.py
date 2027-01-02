"""Works out the way of a packet from the routes that the Hub knows. Pure functions.

Two rules stand above everything here:
  - A missing piece of information ends the search with `unknown`. It is never filled with what is likely.
  - Every step says where it comes from, so a person can check it.
"""

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from functools import cached_property
from ipaddress import ip_interface
from typing import Any, Literal

from app.modules.assessment.domain import contains, overlaps, public_v4_size, v4_size
from app.modules.policies.domain import EVERYTHING, Range, address_range, merge, port_ranges

MAX_STEPS = 24
MAX_PIECES = 8
INTERNET = "internet"
Status = Literal["complete", "none", "unknown"]


def rng(text: str) -> Range:
    found = address_range(text)
    if found is None:
        raise ValueError(f"{text} is not an address")
    return found


def _in(outer: Range, inner: Range) -> bool:
    return contains([outer], [inner])


def _size(r: Range) -> int:
    return (r[1] or 0) - (r[0] or 0)


# -- what is known about the network


@dataclass(frozen=True)
class Subnet:
    name: str
    cidr: str
    table: str = ""
    filter: str = ""
    environment: str = ""
    application: str = ""
    system: str = ""

    @cached_property
    def range(self) -> Range:
        return rng(self.cidr)


@dataclass(frozen=True)
class Route:
    table: str
    prefix: str
    kind: str  # local, firewall, network, internet, none
    target: str = ""

    @cached_property
    def range(self) -> Range:
        return rng(self.prefix)


@dataclass(frozen=True)
class FilterRule:
    """One line of an NSG or a security group. Without a priority every line only allows, as in AWS."""

    filter: str
    direction: str  # in, out
    action: str  # allow, deny
    sources: tuple[str, ...]
    destinations: tuple[str, ...]
    services: tuple[str, ...]
    name: str = ""
    priority: int | None = None


@dataclass(frozen=True)
class Segment:
    """One routing domain: a VNet, a VPC, a transit gateway, a network of a data centre."""

    id: Any
    name: str
    cloud: str = "on_premises"
    account: str = ""
    region: str = ""
    environment: str = ""
    subnets: tuple[Subnet, ...] = ()
    routes: tuple[Route, ...] = ()
    filters: tuple[FilterRule, ...] = ()
    source: str = ""
    read_at: datetime | None = None


@dataclass(frozen=True)
class Interface:
    name: str
    zone: str
    address: str  # with the prefix length
    router: str = "default"
    vsys: str = "vsys1"

    @cached_property
    def range(self) -> Range:
        return rng(self.address)

    @cached_property
    def host(self) -> Range:
        return rng(self.address.split("/")[0])


@dataclass(frozen=True)
class FirewallRoute:
    prefix: str
    next_hop: str = ""  # empty: directly connected
    interface: str = ""
    router: str = "default"

    @cached_property
    def range(self) -> Range:
        return rng(self.prefix)


@dataclass(frozen=True)
class Nat:
    """A NAT rule in the order of evaluation. Empty translations mean that this side stays as it is."""

    name: str
    sources: Sequence[Range]
    destinations: Sequence[Range]
    ports: Sequence[Range]
    source_zones: frozenset[str] = frozenset({"any"})
    destination_zones: frozenset[str] = frozenset({"any"})
    unclear: bool = False  # names an address that has no fixed value
    translated_source: str = ""
    translated_destination: str = ""  # an address, or what could not be turned into one
    destination_range: Range | None = None


@dataclass(frozen=True)
class Gateway:
    """A firewall, or a high-availability pair seen as one."""

    id: Any
    name: str
    names: tuple[str, ...]  # host names and serial numbers under which a route may point here
    interfaces: tuple[Interface, ...] = ()
    routes: tuple[FirewallRoute, ...] = ()
    nat: tuple[Nat, ...] = ()
    read_at: datetime | None = None
    unread: str = ""  # why there are no routes


@dataclass(frozen=True)
class NetworkMap:
    segments: tuple[Segment, ...] = ()
    gateways: tuple[Gateway, ...] = ()

    @cached_property
    def _by_name(self) -> dict[str, Gateway]:
        return {n.lower(): g for g in self.gateways for n in g.names}

    def gateway(self, name: str) -> Gateway | None:
        if found := self._by_name.get(name.strip().lower()):
            return found
        owner = self.owner(name)
        return owner[0] if owner else None

    def owner(self, address: str) -> tuple[Gateway, Interface] | None:
        """The firewall that has this address on one of its interfaces."""
        wanted = address_range(address)
        return next(((g, i) for g in self.gateways for i in g.interfaces if i.host == wanted), None) if wanted else None

    def segment(self, name: str) -> Segment | None:
        return next((s for s in self.segments if s.name.lower() == name.strip().lower()), None)


# -- the answer


@dataclass
class Hop:
    kind: str  # internet, subnet, filter, route, firewall, nat
    title: str
    detail: str = ""
    source: str = ""  # where the Hub knows it from
    read_at: datetime | None = None
    facts: dict[str, Any] = field(default_factory=dict)


@dataclass
class Path:
    source: str
    destination: str
    status: Status
    reason: str = ""
    hops: list[Hop] = field(default_factory=list)
    gateways: list[dict[str, Any]] = field(default_factory=list)
    source_filter: tuple[str, str] = ("none", "")
    destination_filter: tuple[str, str] = ("none", "")
    source_place: dict[str, str] = field(default_factory=dict)
    destination_place: dict[str, str] = field(default_factory=dict)
    symmetric: bool | None = None
    return_reason: str = ""


class _Stop(Exception):
    def __init__(self, status: Status, reason: str):
        super().__init__(reason)
        self.status: Status = status
        self.reason = reason


def _unknown(reason: str) -> _Stop:
    return _Stop("unknown", reason)


@dataclass(frozen=True)
class Place:
    """Where an address lives."""

    segment: Segment | None = None
    subnet: Subnet | None = None
    gateway: Gateway | None = None
    interface: Interface | None = None

    @property
    def internet(self) -> bool:
        return self.segment is None and self.gateway is None

    def facts(self) -> dict[str, str]:
        if self.segment and self.subnet:
            s = self.segment
            return {
                "network": s.name, "subnet": self.subnet.name, "cidr": self.subnet.cidr, "cloud": s.cloud,
                "environment": self.subnet.environment or s.environment, "application": self.subnet.application,
                "system": self.subnet.system, "filter": self.subnet.filter, "zone": "",
            }  # fmt: skip
        if self.gateway and self.interface:
            i = self.interface
            return {
                "network": self.gateway.name, "subnet": i.name, "cidr": i.address, "cloud": "on_premises",
                "environment": "", "application": "", "system": "", "filter": "", "zone": i.zone,
            }  # fmt: skip
        return {"network": "Internet", "subnet": "", "cidr": "", "cloud": INTERNET, "environment": "",
                "application": "", "system": "", "filter": "", "zone": ""}  # fmt: skip


def is_public(r: Range) -> bool:
    size = v4_size([r])
    return size > 0 and public_v4_size([r]) == size


def locate(m: NetworkMap, text: str) -> list[tuple[str, Place]]:
    """The subnets that hold this address. A large network may spread over several, and then each one counts."""
    if text == "any":
        raise _unknown("Any address has no single place in the network.")
    wanted = rng(text)
    known = [(s.range, s.cidr, Place(segment=g, subnet=s)) for g in m.segments for s in g.subnets]
    direct = [(i.range, i.address, Place(gateway=g, interface=i)) for g in m.gateways for i in g.interfaces]
    for group in (known, direct):  # the map of a cloud or a site says more than the interface of a firewall
        holding = [(r, p) for r, _, p in group if _in(r, wanted)]
        if holding:
            smallest = min(_size(r) for r, _ in holding)
            best = [p for r, p in holding if _size(r) == smallest]
            places = {p.facts()["network"] for p in best}
            if len(places) > 1:
                raise _unknown(f"{text} exists in more than one network: {', '.join(sorted(places))}.")
            return [(text, best[0])]
    inside = [(r, cidr, p) for r, cidr, p in known if _in(wanted, r)]
    inside += [
        (r, _net(cidr), p) for r, cidr, p in direct if _in(wanted, r) and not any(overlaps([r], [k[0]]) for k in known)
    ]
    if inside:
        if merge(r for r, _, _ in inside) != [wanted]:
            raise _unknown(f"Only a part of {text} is in a subnet that the Hub knows.")
        if len(inside) > MAX_PIECES:
            raise _unknown(f"{text} covers {len(inside)} subnets. Ask for smaller networks.")
        return [(cidr, p) for _, cidr, p in inside]
    if is_public(wanted):
        return [(text, Place())]
    raise _unknown(f"No subnet is known for {text}.")


def _net(address: str) -> str:
    return str(ip_interface(address).network)


# -- filters


def service_ranges(services: Iterable[str]) -> tuple[list[Range], bool]:
    """Port ranges, and whether ICMP is among them."""
    listed = list(services)
    if "any" in listed:
        return EVERYTHING, True
    return merge(r for s in listed if "/" in s for r in port_ranges(s) or []), "icmp" in listed


def judge_filter(
    segment: Segment, subnet: Subnet, direction: str, source: Range | None, destination: Range | None,
    services: Sequence[str],
) -> tuple[str, str]:  # fmt: skip
    """allowed, blocked, partly, unknown or none, and the line that decides. None for an address is the internet."""
    if not subnet.filter:
        if segment.cloud == "on_premises":
            return "none", "No security group applies here."
        return "unknown", f"The map does not say which NSG or security group protects {subnet.name}."
    lines = [f for f in segment.filters if f.filter == subnet.filter and f.direction == direction]
    if not lines:
        return (
            "unknown",
            f"The {'inbound' if direction == 'in' else 'outbound'} rules of {subnet.filter} are not known.",
        )
    ordered = all(f.priority is not None for f in lines)
    if ordered:
        lines.sort(key=lambda f: f.priority or 0)
    ports, icmp = service_ranges(services)
    partly = unclear = ""
    for line in lines:
        called = line.name or f"priority {line.priority}" if line.priority is not None else line.name or line.filter
        sides = [_side(segment, line.sources, source), _side(segment, line.destinations, destination)]
        open_ports, open_icmp = service_ranges(line.services)
        all_ports = contains(open_ports, ports) and (open_icmp or not icmp)
        some_ports = overlaps(open_ports, ports) or (open_icmp and icmp)
        if "no" in sides or not some_ports:
            continue
        if "unclear" in sides:
            unclear = unclear or called
        elif all_ports and sides == ["all", "all"]:
            if unclear and ordered:
                return "unknown", f"{subnet.filter}: “{unclear}” names a group or tag that the map does not explain."
            if line.action == "allow":
                if partly and ordered:
                    return "partly", f"{subnet.filter}: “{partly}” decides about a part of this traffic."
                return "allowed", f"{subnet.filter}: “{called}” allows it."
            return "blocked", f"{subnet.filter}: “{called}” blocks it."
        else:
            partly = partly or called
    if unclear:
        return "unknown", f"{subnet.filter}: “{unclear}” names a group or tag that the map does not explain."
    if partly:
        return "partly", f"{subnet.filter}: “{partly}” only covers a part of this traffic."
    if ordered:
        return "unknown", f"{subnet.filter}: no line matches, and the map does not hold the default rules."
    return "blocked", f"{subnet.filter}: no line allows it."


def _side(segment: Segment, names: Sequence[str], wanted: Range | None) -> str:
    """Whether the traffic is inside: all, some, no, or unclear."""
    ranges: list[Range] = []
    unclear = False
    for name in names:
        low = name.strip().lower()
        if low in ("any", "*", "0.0.0.0/0"):
            return "all"
        if low == INTERNET:
            if wanted is None or is_public(wanted):
                return "all"
        elif found := address_range(name):
            ranges.append(found)
        elif members := [s.range for s in segment.subnets if s.filter == name]:
            ranges += members
        else:
            unclear = True
    if wanted is not None:
        known = merge(ranges)
        if contains(known, [wanted]):
            return "all"
        if overlaps(known, [wanted]):
            return "unclear" if unclear else "some"
    return "unclear" if unclear else "no"


# -- the way


@dataclass(frozen=True)
class _Choice:
    range: Range
    prefix: str
    key: tuple[Any, ...]
    route: Any


def _best(choices: Iterable[_Choice], wanted: Range, where: str, text: str) -> _Choice | None:
    """The longest prefix wins. A network that needs two different routes has no single answer."""
    listed = list(choices)
    holding = [c for c in listed if _in(c.range, wanted)]
    best = min(holding, key=lambda c: _size(c.range), default=None)
    for c in listed:
        if (best is None or c.key != best.key) and _in(wanted, c.range) and c.range != wanted:
            raise _unknown(f"{where}: {c.prefix} inside {text} takes another route. Ask for the parts separately.")
        if best is not None and c.range == best.range and c.key != best.key:
            raise _unknown(f"{where}: two equal routes lead to {best.prefix}.")
    return best


class _Walk:
    def __init__(self, m: NetworkMap, source: str, destination: str, services: Sequence[str]):
        self.map, self.services = m, services
        self.source, self.destination = source, destination
        self.hops: list[Hop] = []
        self.gateways: list[dict[str, Any]] = []
        self.source_filter: tuple[str, str] = ("none", "")
        self.destination_filter: tuple[str, str] = ("none", "")
        self.end: Place | None = None
        self._seen: set[tuple[Any, ...]] = set()

    # Addresses as ranges. None is the internet as a whole, which only happens for its own public addresses.
    @property
    def _to(self) -> Range:
        return rng(self.destination)

    def run(self, start: Place, end: Place) -> None:
        self.end = end
        if start.internet:
            self.hops.append(Hop(INTERNET, "Internet", self.source))
            gateway, interface = self._public_side()
            self._firewall(gateway, interface)
            return
        if start.segment and start.subnet:
            self._subnet(start, "out")
            self._segment(start.segment, start.subnet.table, start.subnet.name, start.subnet)
            return
        if start.gateway and start.interface:
            i = start.interface
            self.hops.append(
                Hop(
                    "subnet",
                    f"Network of {i.name}",
                    i.address,
                    start.gateway.name,
                    start.gateway.read_at,
                    start.facts(),
                )
            )
            if _in(i.range, self._to):
                raise _Stop("complete", "Both sides are in the same network, so no firewall sees this traffic.")
            self._firewall(start.gateway, i)

    def back_in(self, gateway: Gateway, entry: Interface, end: Place) -> None:
        self.end = end
        self._firewall(gateway, entry)

    def _step(self, *key: Any) -> None:
        if key in self._seen or len(self._seen) >= MAX_STEPS:
            raise _Stop("none", "The routes form a loop, so the traffic never arrives.")
        self._seen.add(key)

    def _public_side(self) -> tuple[Gateway, Interface]:
        """The firewall that answers for a public address: through NAT, or because the address is its own network."""
        if not is_public(self._to):
            raise _Stop(
                "none",
                f"{self.destination} is a private address, which the internet cannot reach. Name the public one.",
            )
        for g in self.map.gateways:
            if any(
                n.destination_range and contains(n.destinations, [self._to]) and n.destinations != EVERYTHING
                for n in g.nat
            ):
                return g, self._outside(g)
        for g in self.map.gateways:
            for i in g.interfaces:
                if _in(i.range, self._to):
                    return g, i
        raise _unknown(f"No firewall is known that answers for {self.destination}.")

    def _outside(self, g: Gateway) -> Interface:
        found = self._lookup(g, None, rng(self.source), self.source)
        if isinstance(found.route, Interface):
            return found.route
        interface = next((i for i in g.interfaces if i.name == found.route.interface), None)
        if interface is None:
            raise _unknown(f"{g.name}: the interface towards the internet is not known.")
        return interface

    def _subnet(self, place: Place, direction: str) -> None:
        segment, subnet = place.segment, place.subnet
        assert segment and subnet  # noqa: S101
        self.hops.append(
            Hop(
                "subnet",
                subnet.name,
                f"{subnet.cidr} in {segment.name}",
                segment.source,
                segment.read_at,
                place.facts(),
            )
        )
        a, b = rng(self.source), self._to
        state, text = judge_filter(segment, subnet, direction, a, b, self.services)
        if state != "none":
            title = subnet.filter or "NSG or security group"
            self.hops.append(
                Hop("filter", title, text, segment.source, segment.read_at, {"state": state, "direction": direction})
            )
        if direction == "out":
            self.source_filter = (state, text)
        else:
            self.destination_filter = (state, text)

    def _arrive(self) -> None:
        """At the destination. Its subnet may be on the map, or only known from the firewall."""
        try:
            found = locate(self.map, self.destination)
        except _Stop:
            found = []
        if len(found) == 1 and found[0][1].subnet:
            self.end = found[0][1]
            self._subnet(found[0][1], "in")
        elif len(found) == 1 and (i := found[0][1].interface):
            self.end = found[0][1]
            g = found[0][1].gateway
            self.hops.append(
                Hop(
                    "subnet",
                    f"Network of {i.name}",
                    i.address,
                    g.name if g else "",
                    g.read_at if g else None,
                    found[0][1].facts(),
                )
            )

    def _segment(self, segment: Segment, table: str, came_from: str, start: Subnet | None = None) -> None:
        self._step("segment", segment.name, table, self.destination)
        where = f"{segment.name}, route table {table}" if table else segment.name
        # The subnets of a VNet or VPC reach each other directly. In a data centre each one has a gateway of its own,
        # so there only a written local route lets a subnet reach its neighbour.
        near = [start] if start and segment.cloud == "on_premises" else segment.subnets
        local = [_Choice(s.range, s.cidr, ("local", segment.name), None) for s in near]
        routes = [r for r in segment.routes if r.table == table]
        local += [_Choice(r.range, r.prefix, ("local", segment.name), None) for r in routes if r.kind == "local"]
        choices = [_Choice(r.range, r.prefix, (r.kind, r.target.lower()), r) for r in routes if r.kind != "local"]
        # A route that somebody wrote wins over the built-in one with the same prefix.
        written = {c.range for c in choices}
        choices += [c for c in local if c.range not in written]
        found = _best(choices, self._to, where, self.destination)
        if found is not None and found.route is None:
            self._arrive()
            return
        if not table:
            raise _unknown(f"The map does not say which route table {came_from} uses.")
        if not routes:
            raise _unknown(f"The routes of {where} are not known.")
        if found is None:
            raise _Stop("none", f"{where} has no route to {self.destination}.")
        r: Route = found.route
        self.hops.append(
            Hop("route", f"Route table {table}", f"{r.prefix} to {r.target or r.kind}", segment.source, segment.read_at)
        )
        if r.kind == "none":
            raise _Stop("none", f"{where} drops traffic to {r.prefix}.")
        if r.kind == INTERNET:
            if not is_public(self._to):
                raise _Stop("none", f"{where} sends {self.destination} to the internet, where it cannot arrive.")
            self.hops.append(Hop(INTERNET, "Internet", self.destination))
            self.end = Place()
            return
        if r.kind == "network":
            name, _, other = r.target.partition("#")
            to = self.map.segment(name)
            if to is None:
                raise _unknown(f"{where} leads to {name}, which is not on the map.")
            self._segment(to, other or "main", to.name)
            return
        g = self.map.gateway(r.target)
        if g is None:
            raise _unknown(f"{where} leads to the firewall {r.target}, which the Hub does not know.")
        owner = self.map.owner(r.target)
        self._firewall(g, owner[1] if owner else None)

    def _lookup(self, g: Gateway, router: str | None, wanted: Range, text: str) -> _Choice:
        interfaces = [i for i in g.interfaces if router is None or i.router == router]
        choices = [_Choice(i.range, _net(i.address), ("direct", i.name), i) for i in interfaces]
        taken = {c.range for c in choices}
        choices += [
            _Choice(r.range, r.prefix, ("via", r.next_hop, r.interface), r)
            for r in g.routes
            if (router is None or r.router == router) and r.range not in taken
        ]
        found = _best(choices, wanted, g.name, text)
        if found is None:
            raise _Stop("none", f"{g.name} has no route to {text}.")
        return found

    def _firewall(self, g: Gateway, entry: Interface | None) -> None:
        self._step("firewall", g.id, self.destination)
        if g.unread or not g.interfaces:
            raise _unknown(f"The routes of {g.name} are not known. {g.unread}".strip())
        guessed = entry is None
        if entry is None:
            # A route that only names the firewall. The way back to the source tells the side it comes in on.
            back = self._lookup(g, None, rng(self.source), self.source).route
            entry = back if isinstance(back, Interface) else next(
                (i for i in g.interfaces if i.name == back.interface), None
            )  # fmt: skip
            if entry is None:
                raise _unknown(f"The Hub cannot tell on which interface the traffic enters {g.name}.")
        nat: list[str] = []
        # NAT looks at the zone that the original destination would leave through.
        original = self._exit(g, entry, self._lookup(g, entry.router, self._to, self.destination))
        change = self._nat(g, entry, original)
        if change and change.translated_destination:
            if change.destination_range is None:
                raise _unknown(
                    f"{g.name}: NAT rule {change.name} sends this to {change.translated_destination}, "
                    "which has no fixed address."
                )
            nat.append(f"{change.name}: destination {self.destination} becomes {change.translated_destination}")
            self.destination = change.translated_destination
        found = self._lookup(g, entry.router, self._to, self.destination)
        r = found.route
        leave = self._exit(g, entry, found)
        if leave.vsys != entry.vsys:
            raise _unknown(f"{g.name}: the traffic crosses from {entry.vsys} to {leave.vsys}. Check this by hand.")
        if change and change.translated_source:
            nat.append(f"{change.name}: source {self.source} becomes {change.translated_source}")
        way = "directly connected" if isinstance(r, Interface) else f"via {r.next_hop or leave.name}"
        facts = {
            "id": str(g.id), "name": g.name, "entry": entry.name, "entry_zone": entry.zone, "entry_guessed": guessed,
            "exit": leave.name, "exit_zone": leave.zone, "vsys": entry.vsys, "exit_vsys": leave.vsys, "nat": nat,
            "route": f"{found.prefix} {way}",
        }  # fmt: skip
        self.gateways.append(facts)
        self.hops.append(
            Hop("firewall", g.name, f"{entry.zone} to {leave.zone}, route {facts['route']}", g.name, g.read_at, facts)
        )
        self.hops += [Hop("nat", "NAT", n, g.name, g.read_at) for n in nat]
        if isinstance(r, Interface) or not r.next_hop:
            if _in(leave.range, self._to):
                self._arrive()
                return
            raise _unknown(f"{g.name} sends {self.destination} into {leave.name}, and the other end is not known.")
        if owner := self.map.owner(r.next_hop):
            if owner[0].id != g.id:
                self._firewall(*owner)
                return
            raise _Stop("none", f"{g.name} sends {self.destination} back to itself.")
        hop = rng(r.next_hop)
        near = [(s, n) for s in self.map.segments for n in s.subnets if _in(n.range, hop)]
        if near:
            segment, subnet = min(near, key=lambda x: _size(x[1].range))
            self._segment(segment, subnet.table, subnet.name)
            return
        if is_public(self._to) and self.end and self.end.internet:
            self.hops.append(Hop(INTERNET, "Internet", self.destination))
            return
        raise _unknown(f"{g.name} sends {self.destination} to {r.next_hop}, which is not on the map.")

    def _exit(self, g: Gateway, entry: Interface, found: _Choice) -> Interface:
        r = found.route
        leave = r if isinstance(r, Interface) else next((i for i in g.interfaces if i.name == r.interface), None)
        if leave is None and r.next_hop:
            # Some routes name only the next hop.
            hop = address_range(r.next_hop)
            leave = next((i for i in g.interfaces if hop and i.router == entry.router and _in(i.range, hop)), None)
        if leave is None:
            raise _unknown(f"{g.name}: the interface for {found.prefix} is not known.")
        return leave

    def _nat(self, g: Gateway, entry: Interface, leave: Interface) -> Nat | None:
        """The first NAT rule that matches, as on the firewall."""
        source, ports = rng(self.source), service_ranges(self.services)[0]
        for n in g.nat:
            if not ({"any", entry.zone} & n.source_zones and {"any", leave.zone} & n.destination_zones):
                continue
            if n.unclear:
                raise _unknown(f"{g.name}: NAT rule {n.name} names an address that has no fixed value.")
            if not (overlaps(n.sources, [source]) and overlaps(n.destinations, [self._to])):
                continue
            if ports and not overlaps(n.ports, ports):
                continue
            whole = contains(n.sources, [source]) and contains(n.destinations, [self._to])
            if not whole or (ports and not contains(n.ports, ports)):
                raise _unknown(f"{g.name}: NAT rule {n.name} only applies to a part of this traffic.")
            return n
        return None


def _one_way(
    m: NetworkMap, source: tuple[str, Place], destination: tuple[str, Place], services: Sequence[str]
) -> tuple[_Walk, Status, str]:
    return _run(_Walk(m, source[0], destination[0], services), lambda w: w.run(source[1], destination[1]))


def _run(walk: _Walk, go: Callable[[_Walk], None]) -> tuple[_Walk, Status, str]:
    try:
        go(walk)
    except _Stop as stop:
        return walk, stop.status, stop.reason
    return walk, "complete", ""


def trace(m: NetworkMap, source: str, destination: str, services: Sequence[str]) -> list[Path]:
    """The way there, compared with the way back. One path for each pair of subnets."""
    try:
        sources, destinations = locate(m, source), locate(m, destination)
    except _Stop as stop:
        return [
            Path(
                source,
                destination,
                stop.status,
                stop.reason,
                source_place=_place(m, source),
                destination_place=_place(m, destination),
            )
        ]
    if len(sources) * len(destinations) > MAX_PIECES:
        return [Path(source, destination, "unknown", "The networks cover too many subnets. Ask for smaller ones.")]
    return [_pair(m, s, d, services) for s in sources for d in destinations]


def _place(m: NetworkMap, text: str) -> dict[str, str]:
    try:
        found = locate(m, text)
    except _Stop:
        return {}
    return found[0][1].facts() if len(found) == 1 else {}


def _pair(m: NetworkMap, source: tuple[str, Place], destination: tuple[str, Place], services: Sequence[str]) -> Path:
    if source[1].internet and destination[1].internet:
        return Path(
            source[0],
            destination[0],
            "none",
            "Both sides are on the internet.",
            source_place=source[1].facts(),
            destination_place=destination[1].facts(),
        )
    walk, status, reason = _one_way(m, source, destination, services)
    end = walk.end or destination[1]
    path = Path(
        source[0], destination[0], status, reason, walk.hops, walk.gateways, walk.source_filter,
        walk.destination_filter, source[1].facts(), end.facts(),
    )  # fmt: skip
    if status != "complete" or not walk.gateways:
        return path
    if end.internet:
        # The answer comes back to the public side of the last firewall.
        last = walk.gateways[-1]
        gateway = next(g for g in m.gateways if str(g.id) == last["id"])
        entry = next(i for i in gateway.interfaces if i.name == last["exit"])
        back, back_status, back_reason = _run(
            _Walk(m, walk.destination, walk.source, services), lambda w: w.back_in(gateway, entry, source[1])
        )
    else:
        back, back_status, back_reason = _one_way(m, (walk.destination, end), (walk.source, source[1]), services)
    if back_status != "complete":
        path.return_reason = back_reason
        return path
    there, home = [g["name"] for g in walk.gateways], [g["name"] for g in reversed(back.gateways)]
    path.symmetric = there == home
    if not path.symmetric:
        path.return_reason = f"There: {', '.join(there)}. Back: {', '.join(home) or 'no firewall'}."
    return path
