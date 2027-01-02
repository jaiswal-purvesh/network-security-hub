"""The file with the network map: what the sheets hold, and how they are checked. No database, no web."""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from ipaddress import ip_network
from itertools import pairwise
from typing import Any

from app.modules.policies.domain import port_ranges

CLOUDS = ("azure", "aws", "oci", "gcp", "on_premises")
_CLOUD_NAMES = {
    "azure": "azure", "aws": "aws", "oci": "oci", "oracle": "oci", "gcp": "gcp", "google": "gcp",
    "on premises": "on_premises", "on-premises": "on_premises", "on_premises": "on_premises", "onprem": "on_premises",
    "data centre": "on_premises", "data center": "on_premises",
}  # fmt: skip
_ENVIRONMENTS = {
    "production": "production", "prod": "production", "dr": "dr", "uat": "uat", "test": "test",
    "development": "development", "dev": "development", "lab": "lab",
}  # fmt: skip
_KINDS = {
    "firewall": "firewall", "appliance": "firewall", "virtual appliance": "firewall", "network": "network",
    "peering": "network", "vnet": "network", "vpc": "network", "transit": "network", "internet": "internet",
    "none": "none", "blackhole": "none", "local": "local",
}  # fmt: skip
# sheet -> columns. A star marks what must be filled in.
SHEETS: dict[str, tuple[str, ...]] = {
    "Networks": ("Name*", "Cloud*", "Account", "Region", "Environment"),
    "Subnets": (
        "Network*", "Name*", "CIDR*", "Route table", "Security group", "Environment", "Application", "System",
    ),
    "Routes": ("Network*", "Route table*", "Prefix*", "Next hop type*", "Next hop"),
    "Security rules": (
        "Network*", "Security group*", "Direction*", "Priority", "Action*", "Source*", "Destination*", "Service*",
        "Name",
    ),
}  # fmt: skip
HELP: tuple[tuple[str, str], ...] = (
    ("Networks", "One line for each VNet, VPC, transit gateway or site. Cloud: Azure, AWS, OCI, GCP or On premises."),
    ("Subnets", "Every subnet with its route table and its NSG or security group. Environment only where it differs."),
    ("Routes", "Next hop type: Firewall (host name, serial number or interface address), Network (the name of another "
     "network, and #table when it is not its table main), Internet, None or Local."),
    ("Security rules", "NSG lines with their priority, including the default rules. Security groups of AWS without "
     "a priority. Source and destination: addresses, Any, Internet or a security group. Several with commas."),
    ("Service", "TCP/443, UDP/53, TCP/8000-8100, ICMP or Any. Several with commas."),
    ("Replacing", "A network in the file replaces the one with the same name. Networks that are not in the file stay."),
)  # fmt: skip
MAX_PROBLEMS = 100


@dataclass
class ParsedSegment:
    name: str
    cloud: str
    account: str = ""
    region: str = ""
    environment: str | None = None
    subnets: list[dict[str, Any]] = field(default_factory=list)
    routes: list[dict[str, Any]] = field(default_factory=list)
    filters: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class ParsedMap:
    segments: list[ParsedSegment] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def _key(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def _services(text: str) -> list[str] | None:
    result = []
    for part in filter(None, re.split(r"[,;]+", text.lower().replace(" ", ""))):
        if part in ("any", "*", "all"):
            return ["any"]
        if part == "icmp":
            result.append("icmp")
        elif re.fullmatch(r"(tcp|udp|sctp)/(any|\*)", part):
            result.append(f"{part.split('/')[0]}/0-65535")
        elif "/" in part and port_ranges(part):
            result.append(part)
        else:
            return None
    return result or None


def parse(sheets: Mapping[str, Sequence[tuple[str, ...]]]) -> ParsedMap:
    out = ParsedMap()
    known = {_key(title): rows for title, rows in sheets.items()}
    tables: dict[str, list[tuple[int, dict[str, str]]]] = {}
    for sheet, columns in SHEETS.items():
        rows = known.get(_key(sheet))
        if rows is None:
            if sheet in ("Networks", "Subnets"):
                out.problems.append(f"The sheet {sheet} is missing.")
            tables[sheet] = []
            continue
        tables[sheet] = _table(sheet, columns, rows, out.problems)
    if out.problems:
        return out
    segments: dict[str, ParsedSegment] = {}
    for line, row in tables["Networks"]:
        where = f"Networks, row {line}"
        cloud = _CLOUD_NAMES.get(row["cloud"].lower())
        if cloud is None:
            out.problems.append(f"{where}: “{row['cloud'][:40]}” is not a cloud the Hub knows.")
        if row["name"].lower() in segments:
            out.problems.append(f"{where}: {row['name'][:60]} is there twice.")
        segments[row["name"].lower()] = ParsedSegment(
            row["name"][:100], cloud or "on_premises", row["account"][:200], row["region"][:100],
            _environment(row["environment"], where, out.problems),
        )  # fmt: skip
    for sheet, add in (("Subnets", _subnet), ("Routes", _route), ("Security rules", _filter)):
        for line, row in tables[sheet]:
            where = f"{sheet}, row {line}"
            segment = segments.get(row["network"].lower())
            if segment is None:
                out.problems.append(f"{where}: the network “{row['network'][:60]}” is not in the sheet Networks.")
                continue
            add(segment, row, where, out.problems)
    for s in segments.values():
        _consistent(s, out.problems)
    if not segments and not out.problems:
        out.problems.append("The file holds no network.")
    out.segments = list(segments.values())
    del out.problems[MAX_PROBLEMS:]
    return out


def _table(
    sheet: str, columns: Sequence[str], rows: Sequence[tuple[str, ...]], problems: list[str]
) -> list[tuple[int, dict[str, str]]]:
    if not rows:
        problems.append(f"The sheet {sheet} has no title row.")
        return []
    titles = [_key(t) for t in rows[0]]
    place = {_key(c): titles.index(_key(c)) if _key(c) in titles else None for c in columns}
    if lost := [c.rstrip("*") for c in columns if c.endswith("*") and place[_key(c)] is None]:
        problems.append(f"The sheet {sheet} has no column {', '.join(lost)}.")
        return []
    result = []
    for line, cells in enumerate(rows[1:], start=2):
        row = {k: cells[i] if i is not None and i < len(cells) else "" for k, i in place.items()}
        if empty := [c.rstrip("*") for c in columns if c.endswith("*") and not row[_key(c)]]:
            problems.append(f"{sheet}, row {line}: {', '.join(empty)} is empty.")
        else:
            result.append((line, row))
    return result


def _environment(text: str, where: str, problems: list[str]) -> str | None:
    if not text:
        return None
    found = _ENVIRONMENTS.get(text.lower())
    if found is None:
        problems.append(f"{where}: “{text[:40]}” is not an environment the Hub knows.")
    return found


def _network(text: str, where: str, problems: list[str]) -> str | None:
    try:
        return str(ip_network(text))
    except ValueError:
        problems.append(f"{where}: “{text[:60]}” is not a network, or does not start at a network address.")
        return None


def _subnet(s: ParsedSegment, row: dict[str, str], where: str, problems: list[str]) -> None:
    if cidr := _network(row["cidr"], where, problems):
        s.subnets.append(
            {
                "name": row["name"][:100], "cidr": cidr, "table": row["route_table"][:100],
                "filter": row["security_group"][:100], "application": row["application"][:200],
                "environment": _environment(row["environment"], where, problems) or "", "system": row["system"][:200],
            }
        )  # fmt: skip


def _route(s: ParsedSegment, row: dict[str, str], where: str, problems: list[str]) -> None:
    prefix, kind = _network(row["prefix"], where, problems), _KINDS.get(row["next_hop_type"].lower())
    if kind is None:
        problems.append(f"{where}: “{row['next_hop_type'][:40]}” is not a type of next hop.")
    elif kind in ("firewall", "network") and not row["next_hop"]:
        problems.append(f"{where}: the next hop is empty.")
    elif prefix:
        table, target = row["route_table"][:100], row["next_hop"][:200]
        s.routes.append({"table": table, "prefix": prefix, "kind": kind, "target": target})


def _filter(s: ParsedSegment, row: dict[str, str], where: str, problems: list[str]) -> None:
    direction = {"in": "in", "inbound": "in", "ingress": "in", "out": "out", "outbound": "out", "egress": "out"}.get(
        row["direction"].lower()
    )
    action = {"allow": "allow", "permit": "allow", "deny": "deny", "block": "deny"}.get(row["action"].lower())
    services = _services(row["service"])
    priority = row["priority"].removesuffix(".0")
    if direction is None:
        problems.append(f"{where}: the direction has to be In or Out.")
    if action is None:
        problems.append(f"{where}: the action has to be Allow or Deny.")
    if services is None:
        problems.append(f"{where}: “{row['service'][:60]}” is not a service.")
    if priority and not priority.isdigit():
        problems.append(f"{where}: “{priority[:20]}” is not a priority.")
    if action == "deny" and not priority:
        problems.append(f"{where}: a line that denies needs a priority.")
    if direction and action and services and (not priority or priority.isdigit()):
        s.filters.append(
            {
                "filter": row["security_group"][:100], "direction": direction, "action": action,
                "priority": int(priority) if priority else None, "services": services, "name": row["name"][:100],
                "sources": _names(row["source"]), "destinations": _names(row["destination"]),
            }
        )  # fmt: skip


def _names(text: str) -> list[str]:
    return [p.strip()[:100] for p in re.split(r"[,;\n]+", text) if p.strip()][:500]


def _consistent(s: ParsedSegment, problems: list[str]) -> None:
    """Mistakes that would lead to a wrong path, and that one line alone does not show."""
    if not s.subnets and not s.routes:
        problems.append(f"{s.name}: has no subnet and no route.")
    nets = sorted((ip_network(n["cidr"]), n["name"]) for n in s.subnets if ":" not in n["cidr"])
    for (a, first), (b, second) in pairwise(nets):
        if a.overlaps(b):  # type: ignore[arg-type]
            problems.append(f"{s.name}: the subnets {first} and {second} overlap.")
    tables = {r["table"] for r in s.routes}
    for n in s.subnets:
        if n["table"] and n["table"] not in tables:
            problems.append(f"{s.name}: subnet {n['name']} uses the route table {n['table']}, which has no routes.")
    groups = {f["filter"] for f in s.filters}
    for n in s.subnets:
        if n["filter"] and n["filter"] not in groups:
            problems.append(f"{s.name}: subnet {n['name']} uses {n['filter']}, which has no rules.")
    for name in groups:
        lines = [f for f in s.filters if f["filter"] == name]
        if 0 < sum(f["priority"] is None for f in lines) < len(lines):
            problems.append(f"{s.name}: {name} has lines with and without a priority.")
