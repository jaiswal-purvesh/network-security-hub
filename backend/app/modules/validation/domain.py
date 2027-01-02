"""The network standards, and the checks of one network rule against them. No database, no web.

A standard that nobody has set is not a standard that is met: its check answers `unverified`.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from fnmatch import fnmatchcase
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

from app.modules.assessment.domain import overlaps
from app.modules.network.path import INTERNET, Path, service_ranges

Status = Literal["pass", "fail", "warning", "unverified", "not_applicable"]
Decision = Literal["allowed", "review", "blocked"]
Needed = Literal["required", "not_required"]
PolicyState = Literal["allowed", "narrower", "blocked", "partly", "none", "unclear"]
ENVIRONMENTS: dict[str, str] = {
    "production": "Production", "dr": "Disaster recovery", "uat": "UAT", "test": "Test",
    "development": "Development", "lab": "Lab", INTERNET: "Internet",
}  # fmt: skip
Place = Literal["production", "dr", "uat", "test", "development", "lab", "internet"]
Text = Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)]
_SERVICE = re.compile(r"^(?:(?:tcp|udp|sctp)/\d{1,5}(?:-\d{1,5})?|icmp)$")


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EnvironmentPair(_Model):
    source: Place
    destination: Place
    decision: Decision


class PortRule(_Model):
    service: Annotated[str, StringConstraints(strip_whitespace=True, to_lower=True, max_length=40)]
    name: Text = ""
    decision: Literal["review", "blocked"]

    @field_validator("service")
    @classmethod
    def _valid(cls, value: str) -> str:
        if not _SERVICE.match(value) or (value != "icmp" and not service_ranges([value])[0]):
            raise ValueError("Write a port as TCP/23, TCP/6000-6010 or ICMP")
        return value


class Standards(_Model):
    """Everything is empty until the Network team fills it in."""

    environments: Annotated[list[EnvironmentPair], Field(max_length=49)] = []
    ports: Annotated[list[PortRule], Field(max_length=500)] = []
    # What applies to a port that is not in the list.
    other_ports: Decision | None = None
    ssl_bypass: Decision | None = None
    # Names for which a bypass is allowed in any case, such as *.bank.example.
    ssl_bypass_names: Annotated[list[Text], Field(max_length=200)] = []
    # Traffic to or from the internet, and traffic between networks of the company.
    inspection_internet: Needed | None = None
    inspection_internal: Needed | None = None
    permanent_access: Decision | None = None
    max_days: Annotated[int, Field(ge=1, le=3650)] | None = None
    justification_length: Annotated[int, Field(ge=1, le=500)] | None = None
    # Older network data cannot prove a path.
    max_age_hours: Annotated[int, Field(ge=1, le=8760)] = 168
    resolve_names: bool = False

    @model_validator(mode="after")
    def _once(self) -> "Standards":
        pairs = [(p.source, p.destination) for p in self.environments]
        if len(set(pairs)) != len(pairs):
            raise ValueError("A pair of environments is there twice")
        if len({p.service for p in self.ports}) != len(self.ports):
            raise ValueError("A port is there twice")
        return self


@dataclass(frozen=True)
class CheckDefinition:
    code: str
    category: str
    title: str
    mandatory: bool  # a failure cannot be approved


CHECKS: dict[str, CheckDefinition] = {
    c.code: c
    for c in (
        CheckDefinition("entry", "Request", "Addresses, protocol and port are valid", True),
        CheckDefinition("source", "Source", "Source network is known", True),
        CheckDefinition("destination", "Destination", "Destination network is known", True),
        CheckDefinition("names", "Destination", "Destination name has an address", True),
        CheckDefinition("environments", "Security", "Environments may talk to each other", True),
        CheckDefinition("ports", "Security", "Port is permitted", True),
        CheckDefinition("breadth", "Security", "Access is not too wide", True),
        CheckDefinition("path", "Path", "Complete path from source to destination", True),
        CheckDefinition("inspection", "Path", "Traffic passes the required firewall", True),
        CheckDefinition("return", "Path", "Way back of the answers", False),
        CheckDefinition("nat", "Path", "Address translation", False),
        CheckDefinition("source_filter", "Source", "NSG or security group of the source", False),
        CheckDefinition("destination_filter", "Destination", "NSG or security group of the destination", False),
        CheckDefinition("policy", "Firewall", "Existing firewall rules", False),
        CheckDefinition("duplicates", "Request", "No other rule asks for the same traffic", False),
        CheckDefinition("ssl_bypass", "Security", "SSL inspection bypass", True),
        CheckDefinition("justification", "Request", "Technical justification", True),
        CheckDefinition("duration", "Request", "Duration of the access", True),
    )
}


@dataclass(frozen=True)
class Result:
    code: str
    status: Status
    observed: str
    expected: str = ""
    risk: str = ""
    remediation: str = ""
    # Names firewalls or rules. People who do not see all of them get a shorter text.
    about_firewalls: bool = False


@dataclass(frozen=True)
class Policy:
    """What the existing rules of one firewall say about the traffic."""

    gateway: str
    state: PolicyState
    rule: str = ""
    scope: str = ""
    applications: tuple[str, ...] = ()


@dataclass(frozen=True)
class Facts:
    """One network rule with everything the checks need to know about it."""

    complete: bool
    trouble: tuple[str, ...]  # missing and unclear entries
    services: tuple[str, ...]
    fqdns: tuple[str, ...]
    # name -> addresses, or the reason why there are none
    resolved: Mapping[str, Sequence[str] | str]
    paths: Sequence[Path]
    environment: str | None  # of the ticket
    ssl_bypass: bool | None
    justification: str
    start_on: date | None
    end_on: date | None
    duplicates: tuple[str, ...] = ()
    breadth: Sequence[tuple[str, str, str, str]] = ()  # worst first: fail or warning, title, reason, remediation
    policies: Sequence[Policy] = ()
    now: datetime = field(default_factory=lambda: datetime.now().astimezone())


def check(f: Facts, s: Standards) -> list[Result]:
    results = [_entry(f)]
    if not f.complete:
        # Nothing sensible can be said about traffic that is not described.
        rest = [c for c in CHECKS if c not in ("entry", "justification", "duration")]
        results += [Result(c, "unverified", "The entry has to be corrected first.") for c in rest]
    else:
        results += [
            _place(f, "source"), _place(f, "destination"), _names(f, s), _environments(f, s), _ports(f, s), _breadth(f),
            _path(f, s), _inspection(f, s), _return(f), _nat(f), _filter(f, "source"), _filter(f, "destination"),
            _policy(f), _duplicates(f), _ssl(f, s),
        ]  # fmt: skip
    results += [_justification(f, s), _duration(f, s)]
    order = list(CHECKS)
    return sorted(results, key=lambda r: order.index(r.code))


def overall(results: Sequence[Result]) -> Status:
    """One number for the rule. A mandatory check that nobody could do weighs more than a warning."""
    must = [r.status for r in results if CHECKS[r.code].mandatory]
    if "fail" in must:
        return "fail"
    if "unverified" in must:
        return "unverified"
    if any(r.status in ("warning", "fail", "unverified") for r in results):
        return "warning"
    return "pass"


def path_status(paths: Sequence[Path]) -> Literal["complete", "none", "unknown"]:
    states = {p.status for p in paths}
    return "none" if "none" in states else "complete" if states == {"complete"} else "unknown"


_NOT_SET = "No standard is set for this. An administrator can add it under Network standards."


def _unset(code: str, observed: str) -> Result:
    return Result(code, "unverified", observed, _NOT_SET, remediation="Set the standard, then validate again.")


def _entry(f: Facts) -> Result:
    if f.complete:
        return Result("entry", "pass", "All entries can be read.")
    return Result(
        "entry", "fail", ". ".join(f.trouble).replace("?. ", "? ").rstrip("?.") + ("?" if f.trouble and f.trouble[-1].endswith("?") else "."), "Source, destination, protocol and port, all valid.",
        "A wrong or wide rule could be made.", "Ask the requester to correct the ticket in ServiceNow.",
    )  # fmt: skip


def _side(p: Path, side: str) -> dict[str, str]:
    return p.source_place if side == "source" else p.destination_place


def _place(f: Facts, side: str) -> Result:
    expected = "A subnet on the network map, in a firewall's network, or a public address."
    lost = [p for p in f.paths if not _side(p, side)]
    if not f.paths or lost:
        named = dict.fromkeys(p.source if side == "source" else p.destination for p in lost)
        why = " ".join(_lost(address, f.fqdns) for address in named) or "The address is not known."
        return Result(
            side, "unverified", why, expected, "The traffic could take a way that nobody checked.",
            "Add the network to the map, or correct the address.",
        )  # fmt: skip
    seen = dict.fromkeys(_describe(_side(p, side)) for p in f.paths)
    return Result(side, "pass", "; ".join(seen), expected, about_firewalls=any(_side(p, side)["zone"] for p in f.paths))


def _lost(address: str, names: Sequence[str]) -> str:
    if address == "any":
        return "“Any” has no single place in the network."
    if address in names:
        return f"{address} has no address that the Hub knows."
    return f"No single subnet is known for {address}."


def _describe(place: Mapping[str, str]) -> str:
    if place["cloud"] == INTERNET:
        return "Internet"
    name = f"{place['subnet']} ({place['cidr']}) in {place['network']}"
    more = [
        place["application"],
        place["system"],
        ENVIRONMENTS.get(place["environment"], ""),
        place["zone"] and f"zone {place['zone']}",
    ]
    return ", ".join([name, *(m for m in more if m)])


def _names(f: Facts, s: Standards) -> Result:
    if not f.fqdns:
        return Result("names", "not_applicable", "The destination is an address.")
    failed = {n: r for n in f.fqdns if isinstance(r := f.resolved.get(n, "It was not looked up."), str)}
    if failed:
        text = "; ".join(f"{n}: {why}" for n, why in failed.items())
        return Result(
            "names", "unverified", text, "Every name leads to an address.",
            "Without an address nobody knows where the traffic goes.",
            "Check the name." if s.resolve_names else "Switch on looking up names under Network standards, or ask for the address.",
        )  # fmt: skip
    found = "; ".join(f"{n}: {', '.join(f.resolved[n])}" for n in f.fqdns)
    return Result(
        "names", "pass", found, "Every name leads to an address.",
        remediation="The addresses can change, so the firewall rule should use the name.",
    )  # fmt: skip


def _environment_of(place: Mapping[str, str]) -> str:
    return INTERNET if place.get("cloud") == INTERNET else place.get("environment", "")


def _environments(f: Facts, s: Standards) -> Result:
    code, rules = "environments", {(p.source, p.destination): p.decision for p in s.environments}
    pairs = {(_environment_of(p.source_place), _environment_of(p.destination_place)) for p in f.paths}
    if not pairs or any("" in p for p in pairs):
        return Result(
            code, "unverified", "The environment of the source or destination is not on the network map.",
            "Both environments are known.", "A test system could reach production.",
            "Add the environment to the network or subnet on the map.",
        )  # fmt: skip
    shown = "; ".join(f"{ENVIRONMENTS[a]} to {ENVIRONMENTS[b]}" for a, b in sorted(pairs))
    decisions = {rules.get(p) for p in pairs}  # type: ignore[arg-type]
    if "blocked" in decisions:
        return Result(
            code, "fail", shown, "The standards do not allow this pair.", "The separation of environments would be broken.",
            "Use a system in the same environment, or request an exception from Information Security.",
        )  # fmt: skip
    if None in decisions:
        return _unset(code, shown)
    named = {e for p in pairs for e in p if e != INTERNET}
    if f.environment and named and f.environment not in named:
        return Result(
            code, "warning", f"{shown}. The ticket says {ENVIRONMENTS.get(f.environment, f.environment)}.",
            "The ticket and the network map agree.", "The request may be for another system than it says.",
            "Ask the requester which environment is meant.",
        )  # fmt: skip
    if "review" in decisions:
        return Result(
            code, "warning", shown, "This pair needs a closer look.", remediation="Check the reason with care."
        )
    return Result(code, "pass", shown, "The standards allow this pair.")


def _ports(f: Facts, s: Standards) -> Result:
    code = "ports"
    ports, icmp = service_ranges(f.services)
    shown = ", ".join(x.upper() for x in f.services)
    hit = [
        p for p in s.ports
        if (p.service == "icmp" and icmp) or (p.service != "icmp" and overlaps(service_ranges([p.service])[0], ports))
    ]  # fmt: skip
    named = ", ".join(f"{p.service.upper()}{f' ({p.name})' if p.name else ''}" for p in hit)
    if any(p.decision == "blocked" for p in hit):
        blocked = ", ".join(
            f"{p.service.upper()}{f' ({p.name})' if p.name else ''}" for p in hit if p.decision == "blocked"
        )
        return Result(
            code, "fail", f"{shown} includes {blocked}.", "No port that the standards block.",
            "Such services are often unencrypted or a common target.", "Use a secure alternative.",
        )  # fmt: skip
    if hit:
        return Result(
            code,
            "warning",
            f"{shown} includes {named}.",
            "This port needs a closer look.",
            remediation="Check that it is needed.",
        )
    if s.other_ports is None:
        return _unset(code, shown)
    if s.other_ports == "blocked":
        return Result(
            code,
            "fail",
            shown,
            "Only ports that the standards list.",
            "An unknown service would be opened.",
            "Ask for the port to be added to the standards.",
        )
    if s.other_ports == "review":
        return Result(code, "warning", shown, "Ports that are not listed need a closer look.")
    return Result(code, "pass", shown, "Not on the list of restricted ports.")


def _breadth(f: Facts) -> Result:
    expected = "No security check of the rule analysis would object."
    if not f.breadth:
        return Result("breadth", "pass", "No security check objects to this access.", expected)
    worst = f.breadth[0]
    return Result(
        "breadth", "fail" if worst[0] == "fail" else "warning", " ".join(f"{t}: {r}" for _, t, r, _ in f.breadth), expected,
        "More systems than needed could be reached.", worst[3],
    )  # fmt: skip


def _path(f: Facts, s: Standards) -> Result:
    code, expected = "path", "Every hop from the source to the destination is known."
    state = path_status(f.paths)
    reasons = list(
        dict.fromkeys(f"{p.source} to {p.destination}: {p.reason}" for p in f.paths if p.status != "complete")
    )
    if state == "none":
        return Result(
            code, "fail", " ".join(reasons), expected, "A firewall rule alone would not make this traffic work.",
            "Correct the addresses or the routes first.", about_firewalls=True,
        )  # fmt: skip
    if state == "unknown":
        return Result(
            code, "unverified", " ".join(reasons) or "No path was found.", expected,
            "A firewall on the way could be missed.", "Complete the network map, or have the path checked by hand.",
            about_firewalls=True,
        )  # fmt: skip
    oldest = min((h.read_at for p in f.paths for h in p.hops if h.read_at), default=None)
    if oldest and f.now - oldest > timedelta(hours=s.max_age_hours):
        return Result(
            code, "unverified", f"The network data is from {oldest:%d %b %Y}.",
            f"Network data of the last {s.max_age_hours} hours.", "The routes may have changed.",
            "Synchronise the firewalls, or import a new file with the network map.",
        )  # fmt: skip
    ways = dict.fromkeys(" > ".join([p.source, *(g["name"] for g in p.gateways), p.destination]) for p in f.paths)
    return Result(code, "pass", "; ".join(ways), expected, about_firewalls=True)


def _inspection(f: Facts, s: Standards) -> Result:
    code = "inspection"
    if path_status(f.paths) != "complete":
        return Result(
            code, "unverified", "The path is not known.", "The traffic passes a firewall where the standards demand it.",
            "Traffic could go around the inspection.", "Clear up the path first.",
        )  # fmt: skip
    open_ways, unset, needed = [], False, False
    for p in f.paths:
        internet = INTERNET in (p.source_place.get("cloud"), p.destination_place.get("cloud"))
        inside = not internet and p.source_place.get("cidr") == p.destination_place.get("cidr")
        if inside:
            continue  # one subnet: there is nothing in between
        rule = s.inspection_internet if internet else s.inspection_internal
        needed = needed or rule == "required"
        if not p.gateways and rule == "required":
            open_ways.append(f"{p.source} to {p.destination}")
        unset = unset or rule is None
    names = list(dict.fromkeys(g["name"] for p in f.paths for g in p.gateways))
    shown = f"Inspected by {', '.join(names)}." if names else "No firewall is on the path."
    if open_ways:
        return Result(
            code, "fail", f"There is no firewall from {', '.join(open_ways)}.", "The standards demand a firewall here.",
            "The traffic would not be inspected or logged.", "Route the traffic through a firewall.",
        )  # fmt: skip
    if unset and not names:
        return _unset(code, shown)
    if not names:
        return Result(code, "not_applicable" if not needed else "pass", shown, "No firewall is needed here.")
    return Result(code, "pass", shown, "The traffic passes a firewall.", about_firewalls=True)


def _return(f: Facts) -> Result:
    code, expected = "return", "Answers pass the same firewalls."
    ways = [p for p in f.paths if p.status == "complete" and p.gateways]
    if path_status(f.paths) != "complete":
        return Result(code, "unverified", "The path is not known.", expected)
    if not ways:
        return Result(code, "not_applicable", "No firewall is on the path.", expected)
    if uneven := [p.return_reason for p in ways if p.symmetric is False]:
        return Result(
            code, "warning", " ".join(dict.fromkeys(uneven)), expected,
            "A firewall that sees only one direction drops the connection.", "Correct the routes before the change.",
            about_firewalls=True,
        )  # fmt: skip
    if unclear := [p.return_reason for p in ways if p.symmetric is None]:
        return Result(
            code,
            "unverified",
            f"Way back: {' '.join(dict.fromkeys(unclear))}",
            expected,
            "Connections could fail.",
            "Complete the network map.",
            about_firewalls=True,
        )
    return Result(code, "pass", "The way back is the same.", expected)


def _nat(f: Facts) -> Result:
    code = "nat"
    if path_status(f.paths) != "complete":
        return Result(code, "unverified", "The path is not known.")
    found = list(dict.fromkeys(n for p in f.paths for g in p.gateways for n in g["nat"]))
    if found:
        return Result(code, "pass", "; ".join(found), "The rule uses the original addresses.", about_firewalls=True)
    out = [
        p for p in f.paths if p.destination_place.get("cloud") == INTERNET and p.source_place.get("cloud") != INTERNET
    ]
    if out:
        return Result(
            code, "warning", "No NAT rule on the path translates the source.", "A public source address on the internet.",
            "Answers from the internet would not come back.", "Plan a NAT rule together with this access.",
        )  # fmt: skip
    return Result(code, "not_applicable", "No address is translated.")


def _filter(f: Facts, side: str) -> Result:
    code = f"{side}_filter"
    found = [p.source_filter if side == "source" else p.destination_filter for p in f.paths]
    # Before the packet gets there, nobody asked the filter.
    if side == "destination" and path_status(f.paths) != "complete":
        return Result(code, "unverified", "The path is not known.")
    states = {state for state, _ in found}
    text = " ".join(dict.fromkeys(t for _, t in found if t)) or "No NSG or security group applies here."
    expected = "It allows this traffic."
    if states <= {"none"}:
        return Result(code, "not_applicable", text)
    if states & {"blocked", "partly"}:
        return Result(
            code, "warning", text, expected, "The traffic stays blocked even with the firewall rule.",
            "Plan a change of the NSG or security group as well.",
        )  # fmt: skip
    if "unknown" in states:
        return Result(
            code, "unverified", text, expected, "The traffic could stay blocked.", "Add the rules to the network map."
        )
    return Result(code, "pass", text, expected)


def _policy(f: Facts) -> Result:
    code, expected = "policy", "A new rule is needed, and no earlier rule gets in its way."
    if not f.policies:
        return Result(
            code,
            "not_applicable" if path_status(f.paths) == "complete" else "unverified",
            "No firewall is on the path." if path_status(f.paths) == "complete" else "The path is not known.",
        )
    words = {
        "allowed": "{rule} in {scope} already allows this",
        "narrower": "{rule} in {scope} allows this for {apps}",
        "blocked": "{rule} in {scope} blocks this",
        "partly": "{rule} in {scope} decides about a part of this",
        "none": "no rule decides about this yet",
        "unclear": "{rule} in {scope} names something without a fixed address",
    }
    shown = "; ".join(
        f"{p.gateway}: " + words[p.state].format(rule=p.rule, scope=p.scope, apps=", ".join(p.applications))
        for p in f.policies
    )
    states = {p.state for p in f.policies}
    if states == {"allowed"}:
        return Result(
            code, "warning", f"{shown}.", expected, "A second rule for the same traffic.",
            "No change is needed on the firewalls. If the traffic does not work, look at the log first.", about_firewalls=True,
        )  # fmt: skip
    if "blocked" in states:
        return Result(
            code,
            "warning",
            f"{shown}.",
            expected,
            "A new rule below this one would have no effect.",
            "Find out whether the block is on purpose.",
            about_firewalls=True,
        )
    if states & {"partly", "unclear", "narrower"}:
        return Result(
            code,
            "warning",
            f"{shown}.",
            expected,
            "The new rule could overlap with this one.",
            "Compare both before planning the change.",
            about_firewalls=True,
        )
    return Result(code, "pass", f"{shown}.", expected, about_firewalls=True)


def _duplicates(f: Facts) -> Result:
    if f.duplicates:
        return Result(
            "duplicates", "warning", "; ".join(f.duplicates), "Each access is requested once.",
            "Two rules for the same traffic.", "Keep one of them.",
        )  # fmt: skip
    return Result("duplicates", "pass", "No other open rule asks for this.", "Each access is requested once.")


def _ssl(f: Facts, s: Standards) -> Result:
    code = "ssl_bypass"
    if f.ssl_bypass is False:
        return Result(code, "pass", "No bypass is requested.")
    if f.ssl_bypass is None:
        return Result(code, "not_applicable", "The ticket does not ask for a bypass.")
    if f.fqdns and all(any(fnmatchcase(n, p.lower()) for p in s.ssl_bypass_names) for n in f.fqdns):
        return Result(code, "pass", f"Bypass for {', '.join(f.fqdns)}.", "The names are on the approved list.")
    if s.ssl_bypass is None:
        return _unset(code, "A bypass of the SSL inspection is requested.")
    if s.ssl_bypass == "blocked":
        return Result(
            code, "fail", "A bypass of the SSL inspection is requested.", "Only names on the approved list may bypass it.",
            "Malware and data theft stay invisible in encrypted traffic.", "Leave the inspection on, or have the name approved.",
        )  # fmt: skip
    if s.ssl_bypass == "review":
        return Result(
            code,
            "warning",
            "A bypass of the SSL inspection is requested.",
            "A bypass needs a closer look.",
            "Encrypted traffic would not be inspected.",
            "Check why the inspection is a problem.",
        )
    return Result(code, "pass", "A bypass of the SSL inspection is requested.", "The standards allow it.")


def _justification(f: Facts, s: Standards) -> Result:
    code, text = "justification", f.justification.strip()
    if not text:
        return Result(
            code,
            "fail",
            "There is no justification.",
            "A reason for the access.",
            "Nobody can judge the need.",
            "Ask the requester for the reason.",
        )
    if s.justification_length is None:
        return _unset(code, f"“{text[:200]}”")
    if len(text) < s.justification_length:
        return Result(
            code,
            "fail",
            f"“{text}” has {len(text)} characters.",
            f"At least {s.justification_length} characters.",
            "Nobody can judge the need.",
            "Ask the requester for a fuller reason.",
        )
    return Result(code, "pass", f"“{text[:200]}”", f"At least {s.justification_length} characters.")


def _duration(f: Facts, s: Standards) -> Result:
    code = "duration"
    start = max(f.start_on or f.now.date(), f.now.date())
    if f.end_on is not None:
        if f.start_on and f.end_on < f.start_on:
            return Result(
                code,
                "fail",
                "The end is before the start.",
                "An end after the start.",
                remediation="Ask for the right dates.",
            )
        if f.end_on < f.now.date():
            return Result(
                code,
                "fail",
                f"The access ended on {f.end_on:%d %b %Y}.",
                "An end in the future.",
                remediation="Ask for the right dates.",
            )
        days = (f.end_on - start).days
        if s.max_days is None:
            return _unset(code, f"{days} days, until {f.end_on:%d %b %Y}.")
        if days > s.max_days:
            return Result(
                code,
                "fail",
                f"{days} days, until {f.end_on:%d %b %Y}.",
                f"At most {s.max_days} days.",
                "Forgotten access stays open.",
                "Ask for an earlier end.",
            )
        return Result(code, "pass", f"{days} days, until {f.end_on:%d %b %Y}.", f"At most {s.max_days} days.")
    if s.permanent_access is None:
        return _unset(code, "The access has no end.")
    if s.permanent_access == "blocked":
        return Result(
            code,
            "fail",
            "The access has no end.",
            "Every access has an end.",
            "Forgotten access stays open.",
            "Ask for an end date.",
        )
    if s.permanent_access == "review":
        return Result(
            code,
            "warning",
            "The access has no end.",
            "Permanent access needs a closer look.",
            "Forgotten access stays open.",
            "Ask whether an end date is possible.",
        )
    return Result(code, "pass", "The access has no end.", "The standards allow permanent access.")
