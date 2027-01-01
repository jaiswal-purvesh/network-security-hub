"""The network rules inside a ticket: reading one row, and comparing rows. Pure functions.

What people wrote is never changed. The normalised form stands beside it, and whatever is not certain is reported
instead of guessed.
"""

import hashlib
import json
import re
from collections.abc import Hashable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network
from typing import Any, Literal

from app.modules.policies.domain import EVERYTHING, Range, address_range, merge, port_ranges

MAX_RULES = 100


@dataclass(frozen=True)
class RuleField:
    code: str
    label: str
    titles: tuple[str, ...]  # how the question may be called when no name is set


def _f(code: str, label: str, *more: str) -> RuleField:
    return RuleField(code, label, tuple(_key(t) for t in (code, label, *more)))


def _key(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


RULE_FIELDS: tuple[RuleField, ...] = (
    _f("action", "Actions"),
    _f("source_ip", "Source IP", "source", "source_address"),
    _f("destination_ip", "Destination IP", "destination", "destination_address"),
    _f("source_system", "Source System"),
    _f("destination_fqdn", "Destination FQDN", "fqdn", "destination_url"),
    _f("source_unknown", "Unable To Find Source System"),
    _f("destination_system", "Destination System"),
    _f("source_system_name", "Source System Name"),
    _f("destination_unknown", "Unable To Find Destination System"),
    _f("destination_type", "Destination Type", "protocol"),
    _f("destination_system_name", "Destination System Name"),
    _f("destination_port", "Destination Port", "port", "ports"),
    _f("justification", "Technical Justification", "business_justification"),
    _f("ssl_bypass", "SSL Bypass"),
)
RULE_CODES = tuple(f.code for f in RULE_FIELDS)
LABELS = {f.code: f.label for f in RULE_FIELDS}
_EMPTY = {"", "null", "none", "n/a", "na", "nil", "undefined", "-", "--"}
_TRUE, _FALSE = {"true", "yes", "y", "1"}, {"false", "no", "n", "0"}
_ANY = {"any", "all", "*", "0.0.0.0/0"}
_TCP_NAMES = {"http", "https", "ssl", "tls", "ssh", "sftp", "ftp", "rdp", "ldaps", "smtp"}
# What may stand around a port number. Any other letter makes it unclear.
_PORT_WORDS = re.compile(
    r"\b(?:tcp|udp|sctp|icmp|ports?|and|any|all|https?|ssl|tls|ssh|sftp|ftp|rdp|ldaps|smtp)\b|[/:()]"
)
_PROTOCOLS = ("tcp", "udp", "sctp", "icmp")
_RANGES = ("source_ip", "destination_ip", "destination_port")  # may hold a long dash from Word or Excel
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_SYS_ID = re.compile(r"^[0-9a-f]{32}$")
Cells = Sequence[Mapping[str, str]]  # name, label, value


@dataclass
class ParsedRule:
    sources: list[str] = field(default_factory=list)
    destinations: list[str] = field(default_factory=list)
    fqdns: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)  # tcp/443, udp/1000-2000, icmp, any
    texts: dict[str, str] = field(default_factory=dict)
    source_unknown: bool | None = None
    destination_unknown: bool | None = None
    ssl_bypass: bool | None = None
    missing: list[str] = field(default_factory=list)  # labels
    problems: list[str] = field(default_factory=list)  # has to be clarified
    notes: list[str] = field(default_factory=list)  # worth knowing

    @property
    def entry(self) -> Literal["complete", "incomplete", "invalid"]:
        return "invalid" if self.problems else "incomplete" if self.missing else "complete"

    @property
    def fingerprint(self) -> str | None:
        """The same traffic has the same fingerprint, however it was written."""
        if self.entry != "complete":
            return None
        parts = [sorted(x) for x in (self.sources, self.destinations, self.fqdns, self.services)]
        return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def columns(names: Mapping[str, str], rule_map: Mapping[str, str]) -> dict[str, str]:
    """Which question answers which field. A configured name wins; otherwise the title of the question decides."""
    found: dict[str, str] = {}
    configured = {name for name in rule_map.values() if name}
    for definition in RULE_FIELDS:
        if wanted := rule_map.get(definition.code, ""):
            if wanted in names:
                found[definition.code] = wanted
            continue
        for title in definition.titles:
            match = [n for n, label in names.items() if n not in configured and title in (_key(n), _key(label))]
            if match:
                found[definition.code] = match[0]
                break
    return found


def looks_like_rules(names: Mapping[str, str], rule_map: Mapping[str, str]) -> bool:
    found = columns(names, rule_map)
    return "source_ip" in found and bool({"destination_ip", "destination_fqdn"} & set(found))


def parse_rule(cells: Cells, rule_map: Mapping[str, str]) -> ParsedRule:
    names = {c["name"]: c.get("label", "") for c in cells}
    values = {c["name"]: c.get("value", "") for c in cells}
    given = {
        code: "" if (text := values[name].strip()).lower() in _EMPTY else text
        for code, name in columns(names, rule_map).items()
    }
    given = {code: re.sub("[\u2010-\u2015]", "-", text) if code in _RANGES else text for code, text in given.items()}
    out = ParsedRule()
    get = given.get
    out.sources = _addresses(get("source_ip", ""), LABELS["source_ip"], out)
    out.destinations = _addresses(get("destination_ip", ""), LABELS["destination_ip"], out)
    _names(get("destination_fqdn", ""), out)
    out.services = _services(get("destination_type", ""), get("destination_port", ""), out)
    for code in ("source_unknown", "destination_unknown", "ssl_bypass"):
        setattr(out, code, _flag(get(code, ""), LABELS[code], out))
    for code in (
        "action", "source_system", "source_system_name", "destination_system", "destination_system_name",
        "destination_type", "justification",
    ):  # fmt: skip
        text = get(code, "")
        out.texts[code] = text[: 4000 if code == "justification" else 200]
        if _SYS_ID.match(text):
            out.notes.append(f"{LABELS[code]}: ServiceNow delivered only its internal id")
    if not get("source_ip"):
        out.missing.append(LABELS["source_ip"])
    if not get("destination_ip") and not get("destination_fqdn"):
        out.missing.append("Destination IP or FQDN")
    if not get("justification"):
        out.missing.append(LABELS["justification"])
    return out


def _addresses(text: str, label: str, out: ParsedRule) -> list[str]:
    # A range may be written with spaces around the dash.
    parts = re.split(r"[\s,;]+", re.sub(r"\s*-\s*", "-", text))
    result: dict[str, None] = {}
    for part in filter(None, parts):
        if part.lower() in _ANY:
            result["any"] = None
        elif (clean := _address(part, label, out)) is not None:
            result[clean] = None
    if "any" in result:
        out.notes.append(f"{label}: any address")
    return list(result)


def _address(part: str, label: str, out: ParsedRule) -> str | None:
    try:
        if "/" in part:
            network = ip_network(part, strict=False)
            if ip_address(part.split("/")[0]) != network.network_address:
                out.problems.append(f"{label}: {part} is not the start of a network. Is {network} meant?")
                return None
            return str(network.network_address) if network.num_addresses == 1 else str(network)
        if "-" in part:
            if address_range(part) is None:
                raise ValueError
            return "-".join(str(ip_address(p)) for p in part.split("-", 1))
        return str(ip_address(part))
    except ValueError:
        out.problems.append(f"{label}: “{part[:60]}” is not an address")
        return None


def _names(text: str, out: ParsedRule) -> None:
    label = LABELS["destination_fqdn"]
    result: dict[str, None] = {}
    for part in filter(None, re.split(r"[\s,;]+", text)):
        name = re.sub(r"^[a-z][a-z0-9+.-]*://", "", part, flags=re.IGNORECASE)
        host, _, path = name.partition("/")
        host = re.sub(r":\d{1,5}$", "", host).rstrip(".").lower()
        if path:
            out.notes.append(f"{label}: the path /{path[:60]} is not part of a firewall rule")
        try:
            clean = str(ip_address(host))
        except ValueError:
            pass
        else:
            out.notes.append(f"{label}: {clean} is an address, not a name")
            if clean not in out.destinations:
                out.destinations.append(clean)
            continue
        wildcard = host.startswith("*.")
        try:
            plain = host.removeprefix("*.")
            plain = plain if plain.isascii() else plain.encode("idna").decode()
        except UnicodeError:
            plain = ""
        parts = plain.split(".")
        if len(plain) > 253 or len(parts) < 2 or not all(_LABEL.match(p) for p in parts) or parts[-1].isdigit():
            out.problems.append(f"{label}: “{part[:80]}” is not a full domain name")
            continue
        if wildcard:
            out.notes.append(f"{label}: a wildcard stands for every name below {plain}")
        result[f"*.{plain}" if wildcard else plain] = None
    out.fqdns = list(result)


def _services(kind: str, ports: str, out: ParsedRule) -> list[str]:
    words = set(re.findall(r"[a-z]+", f"{kind} {ports}".lower()))
    protocols = [p for p in _PROTOCOLS if p in words or f"{p}v" in words]
    if not protocols and words & _TCP_NAMES:
        protocols = ["tcp"]
    numbers = _PORT_WORDS.sub(" ", re.sub(r"\s*(?:-|\bto\b)\s*", "-", ports.lower())).strip()
    any_port = bool(set(re.findall(r"[a-z*]+", ports.lower())) & {"any", "all", "*"})
    if any_port and not protocols:
        return ["any"]
    result: dict[str, None] = {}
    if "icmp" in protocols:
        result["icmp"] = None
        protocols.remove("icmp")
        if not protocols:
            return list(result)
    if not ports:
        out.missing.append(LABELS["destination_port"])
    if not protocols:
        out.missing.append("Protocol")
    if not ports:
        return list(result)
    if any_port:
        out.notes.append("Destination Port: any port")
        pieces = ["0-65535"]
    else:
        pieces = [p for p in re.split(r"[\s,;]+", numbers) if p]
        if not pieces:
            out.problems.append(f"Destination Port: “{ports[:40]}” is not a port")
        for piece in list(pieces):
            if port_ranges(piece) is None or piece.split("-")[0] == "0":
                out.problems.append(f"Destination Port: “{piece[:40]}” is not a port")
                pieces.remove(piece)
    for protocol in protocols:
        for piece in pieces:
            first, _, last = piece.partition("-")
            low, high = int(first), int(last or first)
            result[f"{protocol}/{low}" if low == high else f"{protocol}/{low}-{high}"] = None
    return list(result)


def _flag(text: str, label: str, out: ParsedRule) -> bool | None:
    low = text.lower()
    if low in _TRUE:
        return True
    if low in _FALSE:
        return False
    if low:
        out.problems.append(f"{label}: “{text[:40]}” is neither yes nor no")
    return None


# -- comparing


@dataclass(frozen=True)
class Traffic:
    key: Hashable
    sources: Sequence[str]
    destinations: Sequence[str]
    fqdns: Sequence[str]
    services: Sequence[str]


Relation = Literal["duplicate", "covered", "covers", "overlap"]


@dataclass(frozen=True)
class _Shape:
    sources: list[Range]
    destinations: list[Range]
    fqdns: frozenset[str]
    ports: list[Range]
    icmp: bool


def _ranges(items: Iterable[str]) -> list[Range]:
    out: list[Range] = []
    for item in items:
        if item == "any":
            return EVERYTHING
        if found := address_range(item):
            out.append(found)
    return merge(out)


def _shape(t: Traffic) -> _Shape:
    everything = "any" in t.services
    ports = [r for s in t.services if "/" in s for r in port_ranges(s) or []]
    return _Shape(
        _ranges(t.sources), _ranges(t.destinations), frozenset(t.fqdns), EVERYTHING if everything else merge(ports),
        everything or "icmp" in t.services,
    )  # fmt: skip


def _meets(a: Sequence[Range], b: Sequence[Range]) -> bool:
    low, high = float("-inf"), float("inf")
    return any(
        (low if x[0] is None else x[0]) < (high if y[1] is None else y[1])
        and (low if y[0] is None else y[0]) < (high if x[1] is None else x[1])
        for x in a
        for y in b
    )


def _inside(a: Sequence[Range], b: Sequence[Range]) -> bool:
    return merge([*a, *b]) == list(b)


def _name_inside(name: str, names: frozenset[str]) -> bool:
    if name in names:
        return True
    plain = name.removeprefix("*.")
    return any(n.startswith("*.") and plain.endswith(n[1:]) for n in names)


def _covered(a: _Shape, b: _Shape) -> bool:
    """Everything a asks for is in b as well."""
    if b.destinations != EVERYTHING and not all(_name_inside(n, b.fqdns) for n in a.fqdns):
        return False
    return (
        _inside(a.sources, b.sources)
        and _inside(a.destinations, b.destinations)
        and _inside(a.ports, b.ports)
        and (b.icmp or not a.icmp)
    )


def _overlap(a: _Shape, b: _Shape) -> bool:
    names = any(_name_inside(n, b.fqdns) for n in a.fqdns) or any(_name_inside(n, a.fqdns) for n in b.fqdns)
    names = names or bool((a.fqdns and b.destinations == EVERYTHING) or (b.fqdns and a.destinations == EVERYTHING))
    service = _meets(a.ports, b.ports) or (a.icmp and b.icmp)
    return service and _meets(a.sources, b.sources) and (names or _meets(a.destinations, b.destinations))


def relations(rules: Sequence[Traffic]) -> dict[Hashable, list[tuple[Hashable, Relation]]]:
    """For each rule, the others in the same list that ask for the same traffic, in full or in part."""
    result: dict[Hashable, list[tuple[Hashable, Relation]]] = {r.key: [] for r in rules}
    shapes = [(r.key, _shape(r)) for r in rules]
    for i, (first, a) in enumerate(shapes):
        for second, b in shapes[i + 1 :]:
            if not _overlap(a, b):
                continue
            ab, ba = _covered(a, b), _covered(b, a)
            one: Relation = "duplicate" if ab and ba else "covered" if ab else "covers" if ba else "overlap"
            other: Relation = {"covered": "covers", "covers": "covered"}.get(one, one)  # type: ignore[assignment]
            result[first].append((second, one))
            result[second].append((first, other))
    return result


# -- keeping rule numbers


def match_rows(old: Sequence[tuple[Any, str | None, str]], new: Sequence[tuple[str | None, str]]) -> list[Any | None]:
    """Which known rule each row is. Known: (id, row reference, digest). New: (row reference, digest).

    ServiceNow writes all rows again when somebody edits the table, with new references. So a row is recognised by
    its reference, and otherwise by its unchanged content. A row that matches neither is a new rule, because nobody
    can tell which old one it came from. Known rules come in the order in which they are preferred.
    """
    free = {id_: (ref, digest) for id_, ref, digest in old}
    result: list[Any | None] = [None] * len(new)
    for by_reference in (True, False):
        for i, (ref, digest) in enumerate(new):
            if result[i] is not None:
                continue
            for id_, (old_ref, old_digest) in free.items():
                if (by_reference and ref is not None and ref == old_ref) or (not by_reference and digest == old_digest):
                    result[i] = id_
                    del free[id_]
                    break
    return result


def digest(cells: Cells) -> str:
    return hashlib.sha256(
        json.dumps(sorted((c["name"], c.get("value", "")) for c in cells)).encode()
    ).hexdigest()  # fmt: skip
