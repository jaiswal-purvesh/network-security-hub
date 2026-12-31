"""The facts a check works with, and what it answers. No database and no web here.

A check looks at one rule at a time. It may ask the Context about the rules evaluated before it.
"""

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from functools import cached_property
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from app.modules.policies.domain import Range, address_range, complement, merge, port_ranges

Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITIES: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")


def _network(text: str) -> Range:
    found = address_range(text)
    if found is None:
        raise ValueError(text)
    return found


_V4_ALL, _V6_ALL, _V6_GLOBAL = _network("0.0.0.0/0"), _network("::/0"), _network("2000::/3")
# Not reachable from the internet (RFC 1918, 6598, 1122, 3927, 5771, 1112). The documentation ranges of RFC 5737
# are left in: the simulator uses them as public addresses.
_V4_PRIVATE = merge(
    _network(n)
    for n in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.168.0.0/16", "224.0.0.0/3",
    )
)  # fmt: skip


def intersect(a: Sequence[Range], b: Sequence[Range]) -> list[Range]:
    return complement(merge([*complement(a), *complement(b)]))


def contains(outer: Sequence[Range], inner: Sequence[Range]) -> bool:
    """Both from merge(). Every inner range must lie inside one outer range."""
    i = 0
    for low, high in inner:
        while i < len(outer) and (end := outer[i][1]) is not None and (low is not None and end <= low):
            i += 1
        if i == len(outer):
            return False
        start, end = outer[i]
        if start is not None and (low is None or low < start):
            return False
        if end is not None and (high is None or high > end):
            return False
    return True


def overlaps(a: Sequence[Range], b: Sequence[Range]) -> bool:
    return any(
        (h1 is None or l2 is None or l2 < h1) and (h2 is None or l1 is None or l1 < h2) for l1, h1 in a for l2, h2 in b
    )


def _size(ranges: Iterable[Range]) -> int:
    return sum(h - low for low, h in ranges if low is not None and h is not None)


def v4_size(ranges: Sequence[Range]) -> int:
    return _size(intersect(ranges, [_V4_ALL]))


def public_v4_size(ranges: Sequence[Range]) -> int:
    return v4_size(intersect(ranges, complement(_V4_PRIVATE)))


def prefix_size(prefix: int) -> int:
    return 1 << (32 - prefix)


def everything(ranges: Sequence[Range]) -> bool:
    """All of IPv4 or all of IPv6, however it is written: any, 0.0.0.0/0, or two halves."""
    return any(contains(ranges, [whole]) for whole in (_V4_ALL, _V6_ALL))


def open_to_internet(ranges: Sequence[Range]) -> bool:
    """More public addresses than one organisation plausibly owns: over a /8 of IPv4, or a /16 of IPv6."""
    return public_v4_size(ranges) > prefix_size(8) or _size(intersect(ranges, [_V6_GLOBAL])) > 1 << 112


def _extent(ranges: Sequence[Range]) -> tuple[float, float, float]:
    if not ranges:
        return 0, 0, 0
    first, last = ranges[0][0], ranges[-1][1]
    low = float("-inf") if first is None else first
    high = float("inf") if last is None else last
    return low, high, high - low if first is None or last is None else _size(ranges)


def _may_contain(outer: tuple[float, ...], inner: tuple[float, ...]) -> bool:
    return all(outer[i] <= inner[i] and outer[i + 1] >= inner[i + 1] and outer[i + 2] >= inner[i + 2] for i in (0, 3))


# -- one rule


@dataclass(frozen=True)
class Counter:
    """The hit counter of a rule on one firewall."""

    firewall: str
    count: int | None = None  # None: the firewall gave no reading
    last_hit_at: datetime | None = None
    counting_since: datetime | None = None
    read_at: datetime | None = None


@dataclass(frozen=True)
class RuleFacts:
    id: Any
    name: str
    kind: str = "security"
    scope: str = "DG"
    # The scope and all scopes above it. Rules of the same firewall come from one such chain.
    chain: tuple[Any, ...] = ("DG",)
    order: str = "1"  # evaluation order inside a chain, compared as text
    rule_type: str = "universal"
    source_zones: frozenset[str] = frozenset({"any"})
    destination_zones: frozenset[str] = frozenset({"any"})
    sources: tuple[str, ...] = ("any",)
    destinations: tuple[str, ...] = ("any",)
    source_text: Callable[[], Sequence[Range]] = field(default=lambda: [(None, None)], repr=False)
    destination_text: Callable[[], Sequence[Range]] = field(default=lambda: [(None, None)], repr=False)
    port_text: Callable[[], Sequence[Range]] = field(default=lambda: [(None, None)], repr=False)
    negated: bool = False
    unresolved_addresses: tuple[str, ...] = ()
    unresolved_services: tuple[str, ...] = ()
    applications: frozenset[str] = frozenset({"any"})
    services: frozenset[str] = frozenset({"any"})
    action: str | None = "allow"
    enabled: bool = True
    security_profile: str | None = None
    description: str = ""
    tags: tuple[str, ...] = ()
    owner: str | None = None
    application_name: str | None = None
    business_justification: str | None = None
    expires_on: date | None = None
    first_seen_at: datetime | None = None
    targets: frozenset[str] = frozenset()
    firewalls: tuple[str, ...] = ("FW",)
    counters: tuple[Counter, ...] = ()
    logs_traffic: bool = True
    # Conditions that narrow the rule further: users, URL categories, schedule, host checks.
    conditions: tuple[tuple[str, str], ...] = ()
    seen_in_use: bool = False  # the Hub itself saw the counter rise at some time

    # Worked out once, and only when a check asks: a large group has thousands of ranges.
    @cached_property
    def source(self) -> Sequence[Range]:
        return self.source_text()

    @cached_property
    def destination(self) -> Sequence[Range]:
        return self.destination_text()

    @cached_property
    def ports(self) -> Sequence[Range]:
        return self.port_text()

    @cached_property
    def extent(self) -> tuple[float, ...]:
        """Lowest and highest address and the size of both sides. Compared first, because it is quick."""
        return (*_extent(self.source), *_extent(self.destination))

    @cached_property
    def any_source(self) -> bool:
        return everything(self.source)

    @cached_property
    def any_destination(self) -> bool:
        return everything(self.destination)

    @property
    def any_application(self) -> bool:
        return "any" in self.applications

    @cached_property
    def any_service(self) -> bool:
        return "any" in self.services or contains(self.ports, port_ranges("tcp/1-65535") or [])

    @property
    def active_allow(self) -> bool:
        return self.kind == "security" and self.enabled and self.action == "allow"


# -- usage


@dataclass(frozen=True)
class Usage:
    """What the hit counters prove, and what they do not."""

    state: Literal["used", "previously_used", "never_used", "no_counter"]
    last_hit_at: datetime | None
    # No hit is proven since this moment. None when no firewall could tell.
    idle_since: datetime | None
    # Every firewall that receives the rule gave a recent reading.
    complete: bool
    missing: tuple[str, ...]
    counting_since: datetime | None

    def idle_days(self, now: datetime) -> int | None:
        return max(0, (now - self.idle_since).days) if self.idle_since else None

    def unused_for(self, days: int, now: datetime) -> bool:
        """Only true when it is proven: a counter reset a week ago proves one week."""
        return self.complete and self.idle_since is not None and self.idle_since <= now - timedelta(days=days)


STALE_AFTER = timedelta(days=2)


def usage(rule: RuleFacts, now: datetime) -> Usage:
    fresh = [c for c in rule.counters if c.count is not None and c.read_at and now - c.read_at <= STALE_AFTER]
    missing = tuple(sorted(set(rule.firewalls) - {c.firewall for c in fresh}))
    known = [c for c in rule.counters if c.count is not None]
    last = max((c.last_hit_at for c in known if c.last_hit_at), default=None)
    if not known:
        return Usage("no_counter", None, None, False, missing, None)
    # Without a creation or reset date, the Hub can only speak for the time it has known the rule.
    starts = [c.counting_since or rule.first_seen_at or now for c in known]
    # On each firewall the idle time starts at the last hit, or else when counting started. The latest one counts.
    idle = max(c.last_hit_at or start for c, start in zip(known, starts, strict=True))
    ever = last is not None or rule.seen_in_use or any(c.count for c in known)
    if last and now - last < timedelta(days=30):
        state: Any = "used"
    else:
        state = "previously_used" if ever else "never_used"
    return Usage(state, last, idle, not missing and bool(fresh), missing, max(starts))


# -- context


@dataclass
class Context:
    """Everything about a run that is not about one rule."""

    now: datetime
    internet_zones: frozenset[str] = frozenset({"untrust", "internet", "outside", "external", "wan"})
    ticket_prefixes: tuple[str, ...] = ("CHG", "RITM", "REQ", "INC")
    rules: Sequence[RuleFacts] = ()

    @property
    def today(self) -> date:
        return self.now.date()

    def from_internet(self, rule: RuleFacts) -> bool:
        return "any" in rule.source_zones or any(z.lower() in self.internet_zones for z in rule.source_zones)

    def to_internet(self, rule: RuleFacts) -> bool:
        return "any" in rule.destination_zones or any(z.lower() in self.internet_zones for z in rule.destination_zones)

    @cached_property
    def _by_scope(self) -> Mapping[Any, list[RuleFacts]]:
        found: dict[Any, list[RuleFacts]] = {}
        for rule in sorted(self.rules, key=lambda r: r.order):
            if rule.enabled and rule.kind == "security":
                found.setdefault(rule.chain[0], []).append(rule)
        return found

    def hidden_by(self, rule: RuleFacts) -> RuleFacts | None:
        """The first earlier rule that already decides all traffic of this one, on every firewall it reaches."""
        if rule.id not in self._hidden:
            self._hidden[rule.id] = self._search(rule)
        return self._hidden[rule.id]

    @cached_property
    def _hidden(self) -> dict[Any, RuleFacts | None]:
        return {}

    def _search(self, rule: RuleFacts) -> RuleFacts | None:
        if rule.kind != "security" or not rule.enabled or not rule.firewalls:
            return None
        found: RuleFacts | None = None
        for scope in rule.chain:
            for earlier in self._by_scope.get(scope, ()):
                if earlier.order >= rule.order or (found and earlier.order >= found.order):
                    break
                if covers(earlier, rule):
                    found = earlier
                    break
        return found


def _same_or_any(outer: frozenset[str], inner: frozenset[str]) -> bool:
    return "any" in outer or outer >= inner


def covers(a: RuleFacts, b: RuleFacts) -> bool:
    """Whether rule a matches everything rule b matches. When in doubt the answer is no."""
    if not _same_or_any(a.source_zones, b.source_zones) or not _same_or_any(a.destination_zones, b.destination_zones):
        return False
    if a.rule_type not in ("universal", b.rule_type):
        return False
    if not _same_or_any(a.applications, b.applications):
        return False
    if a.targets and not set(b.firewalls) <= set(a.firewalls):
        return False
    if not set(a.conditions) <= set(b.conditions):
        return False
    if "any" not in a.services:
        if "application-default" in a.services:
            # The same default ports, because the applications of b are among those of a.
            if b.services != frozenset({"application-default"}):
                return False
        elif b.unresolved_services or not contains(a.ports, b.ports):
            return False
    return _addresses_cover(a, b)


def _addresses_cover(a: RuleFacts, b: RuleFacts) -> bool:
    if a.negated and a.unresolved_addresses:
        return False  # "everything except" a name that cannot be resolved: nobody knows what is left
    if b.unresolved_addresses:
        # Only the same names in the same place, or any, are certain to include an unknown address.
        same = a.scope == b.scope and a.negated == b.negated
        for outer, inner in ((a.sources, b.sources), (a.destinations, b.destinations)):
            if "any" not in outer and not (same and set(outer) >= set(inner)):
                return False
    if not _may_contain(a.extent, b.extent):
        return False
    return contains(a.source, b.source) and contains(a.destination, b.destination)


# -- checks


@dataclass(frozen=True)
class Detection:
    """One rule has one problem. `reason` stays the same while the problem is the same."""

    reason: str
    evidence: list[tuple[str, str]]


class Undecided:
    """The data proves neither the problem nor its absence. Reports nothing new, and clears nothing either."""


class NoParams(BaseModel):
    model_config = ConfigDict(extra="forbid")


@dataclass(frozen=True)
class Check:
    code: str
    title: str
    category: str
    severity: Severity
    description: str
    remediation: str
    params: type[BaseModel]
    run: Callable[[RuleFacts, Context, Any], Detection | Undecided | None]
