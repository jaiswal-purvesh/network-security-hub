"""Checks a request before people spend time on it. Reads the Hub's copy of the rules; the deployment reads live."""

import re
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta
from ipaddress import ip_network
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.modules.assessment import application as assessment
from app.modules.assessment.domain import Context, Detection, RuleFacts, covers
from app.modules.changes.domain import ACTIVE
from app.modules.changes.infrastructure import BusinessApplication, ChangeRequest
from app.modules.changes.plan import ports_of, ranges_of
from app.modules.firewalls.infrastructure import Scope
from app.modules.identity.domain import Principal
from app.modules.policies.application import Where
from app.modules.policies.domain import address_range, port_ranges
from app.modules.policies.infrastructure import PolicyRule
from app.modules.settings import application as settings

Status = Literal["passed", "warning", "failed", "info"]
_NAME = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9 ._-]{0,62}$")
_BROAD = {
    "any-any", "inbound-unrestricted", "outbound-unrestricted", "public-ssh", "public-rdp", "broad-source",
    "broad-destination", "unnecessary-service", "excessive-permissions",
}  # fmt: skip
# Applications that only ever use one protocol. Enough to catch a slip, not a full catalogue.
_USES = {
    "ssl": "tcp", "web-browsing": "tcp", "ssh": "tcp", "ftp": "tcp", "telnet": "tcp", "ms-rdp": "tcp",
    "smtp-base": "tcp", "mysql": "tcp", "ms-sql-db": "tcp", "oracle": "tcp", "ldap": "tcp",
    "ntp": "udp", "tftp": "udp", "dhcp": "udp", "snmp": "udp", "quic": "udp", "ping": "icmp", "icmp": "icmp",
}  # fmt: skip
_IN_USE = timedelta(days=30)


@dataclass(frozen=True)
class Result:
    code: str
    title: str
    status: Status
    detail: str
    advice: str = ""

    def as_dict(self) -> dict[str, str]:
        return dict(vars(self))


@dataclass
class Fields:
    """What the form holds. The same names as on ChangeRequest."""

    change_type: str
    application_id: Any
    environment: str
    scope_id: Any
    implementation_at: datetime
    emergency: bool = False
    priority: str = "normal"
    sources: list[str] = field(default_factory=list)
    destinations: list[str] = field(default_factory=list)
    protocol: str | None = None
    ports: str = ""
    applications: list[str] = field(default_factory=list)
    source_zones: list[str] = field(default_factory=list)
    destination_zones: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    rule_id: Any = None
    business_justification: str = ""
    expires_on: date | None = None
    implementation_plan: str = ""
    rollback_plan: str = ""
    ticket: str | None = None


def blocked(results: Sequence[dict[str, str]]) -> bool:
    return any(r["status"] == "failed" for r in results)


def validate(
    db: Session, principal: Principal, f: Fields, scope: Scope, rule: PolicyRule | None,
    application: BusinessApplication, *, change_id: Any = None,
) -> list[dict[str, str]]:  # fmt: skip
    results: list[Result] = []
    traffic = f.change_type in ("add", "modify")
    if traffic:
        results += [_addresses("source", "Source", f.sources), _addresses("destination", "Destination", f.destinations)]
        results += [_protocol(f), _applications(f)]
    results += [_dates(f), _texts(f), _owner(principal, application)]
    where = Where.load(db, scope.integration_id)
    results.append(_firewalls(f, scope, rule, where))
    results.append(_other_requests(db, f, change_id))
    if rule is not None:
        results += _existing(rule, f)
    if traffic:
        results.append(_zones(db, f, scope, where))
    # The comparisons need values that make sense.
    if traffic and not any(r.status == "failed" and r.code in _NEEDED for r in results):
        results += _against_policy(db, f, scope, rule, where, application)
    order = {"failed": 0, "warning": 1, "info": 2, "passed": 3}
    return [r.as_dict() for r in sorted(results, key=lambda r: order[r.status])]


_NEEDED = {"source", "destination", "protocol", "applications", "firewalls"}


def _addresses(code: str, title: str, values: list[str]) -> Result:
    title = f"{title} addresses"
    if not values:
        return Result(code, title, "failed", "No address is given.", "Enter an address, a network or a range.")
    if "any" in values:
        if len(values) > 1:
            return Result(code, title, "failed", "Any already includes every other address.", "Remove one of them.")
        return Result(code, title, "warning", "Any address is allowed.", "Name the networks that need this access.")
    bad, loose = [], []
    for v in values:
        if address_range(v) is None:
            bad.append(v)
        elif "/" in v and str(ip_network(v, strict=False)) != _canonical(v):
            loose.append(f"{v} (its network is {ip_network(v, strict=False)})")
    if bad:
        return Result(
            code, title, "failed", f"Not an address, network or range: {', '.join(bad)}.",
            "Use 10.1.2.3, 10.1.0.0/16 or 10.1.2.3-10.1.2.9.",
        )  # fmt: skip
    if loose:
        return Result(
            code, title, "failed", f"The network does not start at this address: {', '.join(loose)}.",
            "Enter the network, or one host with /32 (IPv6: /128).",
        )  # fmt: skip
    repeated = [
        a for a in values if any(a != b and _contains(b, a) for b in values) or values.count(a) > 1
    ]  # fmt: skip
    if repeated:
        listed = ", ".join(sorted(set(repeated)))
        return Result(code, title, "warning", f"Included in another entry: {listed}.", "Remove what is not needed.")
    return Result(code, title, "passed", f"{len(values)} {'entry is' if len(values) == 1 else 'entries are'} valid.")


def _canonical(value: str) -> str:
    address, prefix = value.strip().split("/", 1)
    return f"{ip_network(address)}".split("/")[0] + f"/{prefix}"


def _contains(outer: str, inner: str) -> bool:
    a, b = address_range(outer), address_range(inner)
    assert a and b and a[0] is not None and a[1] is not None and b[0] is not None and b[1] is not None  # noqa: S101
    return a[0] <= b[0] and b[1] <= a[1]


def _protocol(f: Fields) -> Result:
    title = "Protocol and ports"
    if f.protocol is None:
        return Result("protocol", title, "failed", "No protocol is given.")
    if f.protocol == "icmp":
        if f.ports:
            return Result("protocol", title, "failed", "ICMP has no ports.", "Leave the ports empty.")
        return Result("protocol", title, "passed", "ICMP is limited through the application.")
    if not f.ports:
        return Result("protocol", title, "failed", f"{f.protocol.upper()} needs a port.", "Enter 443 or 8000-8100.")
    if not re.fullmatch(r"\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*", f.ports) or not port_ranges(
        f"{f.protocol}/{f.ports}"
    ):
        return Result(
            "protocol", title, "failed", f"Not a valid list of ports: {f.ports}.",
            "Use numbers from 1 to 65535, such as 443 or 8000-8100,9443. A range starts with the lower number.",
        )  # fmt: skip
    if any(int(n) == 0 for n in re.findall(r"\d+", f.ports)):
        return Result("protocol", title, "failed", "Port 0 cannot be used.", "Use numbers from 1 to 65535.")
    count = sum(b - a for a, b in ports_of(f.protocol, f.ports) if a is not None and b is not None)
    if count > 1000:
        return Result(
            "protocol", title, "warning", f"This opens {count:,} ports.", "Ask for the ports that the application uses."
        )
    return Result("protocol", title, "passed", f"{f.protocol.upper()} {f.ports} is valid.")


def _applications(f: Fields) -> Result:
    title = "Application"
    bad = [a for a in f.applications if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,62}", a)]
    if bad:
        return Result("applications", title, "failed", f"Not an App-ID name: {', '.join(bad)}.")
    wrong = [a for a in f.applications if f.protocol and _USES.get(a, f.protocol) != f.protocol]
    if wrong:
        needs = ", ".join(f"{a} uses {_USES[a].upper()}" for a in wrong)
        return Result("applications", title, "failed", f"{needs}, not {(f.protocol or '').upper()}.")
    if f.protocol == "icmp" and "any" in (f.applications or ["any"]):
        return Result("applications", title, "failed", "ICMP needs an application.", "Enter ping or icmp.")
    if not f.applications or "any" in f.applications:
        return Result(
            "applications", title, "warning", "Any application is allowed on these ports.",
            "Name the application, such as ssl or ms-sql-db, so nothing else can use the opening.",
        )  # fmt: skip
    return Result("applications", title, "passed", ", ".join(f.applications))


def _dates(f: Fields) -> Result:
    title, now = "Dates", utcnow()
    if f.implementation_at < now - timedelta(hours=1):
        return Result("dates", title, "failed", "The implementation date has passed.", "Choose a later date.")
    if f.expires_on:
        if f.change_type in ("disable", "remove"):
            return Result("dates", title, "failed", "An expiry date has no meaning for this change type.")
        if f.expires_on <= f.implementation_at.date():
            return Result("dates", title, "failed", "The access would expire before it exists.")
        return Result("dates", title, "passed", f"Expires on {f.expires_on:%d %b %Y}.")
    if f.change_type == "add":
        return Result(
            "dates", title, "warning", "The access has no end.",
            "Set an expiry date, unless the application needs it for as long as it exists.",
        )  # fmt: skip
    return Result("dates", title, "passed", "The implementation date is in the future.")


def _texts(f: Fields) -> Result:
    title = "Justification and plans"
    short = [
        name
        for name, text, least in (
            ("business justification", f.business_justification, 20),
            ("implementation plan", f.implementation_plan, 10),
            ("rollback plan", f.rollback_plan, 10),
        )
        if len(text.strip()) < least
    ]
    if short:
        return Result("texts", title, "failed", f"Missing or too short: {', '.join(short)}.")
    return Result("texts", title, "passed", "All texts are there.")


def _owner(principal: Principal, application: BusinessApplication) -> Result:
    title, owner = "Application owner", application.owner
    if not application.is_active:
        return Result("owner", title, "failed", f"{application.name} is no longer in use.")
    if not owner.is_active:
        return Result(
            "owner", title, "failed", f"The owner of {application.name}, {owner.display_name}, is disabled.",
            "Ask a platform administrator to name a new owner.",
        )  # fmt: skip
    if owner.id == principal.user_id:
        return Result(
            "owner", title, "failed", f"You own {application.name}, so you would approve your own request.",
            "Ask a colleague to submit it.",
        )  # fmt: skip
    if "change:decide" not in {p.code for a in owner.assignments for p in a.role.permissions}:
        return Result("owner", title, "failed", f"{owner.display_name} has no role that may decide on changes.")
    return Result("owner", title, "passed", f"{owner.display_name} decides for {application.name}.")


def _firewalls(f: Fields, scope: Scope, rule: PolicyRule | None, where: Where) -> Result:
    title = "Firewall and device group"
    if scope.kind != "device_group" or scope.integration.type != "panorama":
        return Result("firewalls", title, "failed", "Changes are only possible in a device group of a Panorama.")
    if scope.removed_at is not None:
        return Result("firewalls", title, "failed", f"{scope.name} no longer exists on Panorama.")
    below = where.below.get(scope.id, [])
    if not below:
        return Result("firewalls", title, "failed", f"{scope.name} has no firewalls.")
    known = {x.external_id for x in below}
    if missing := [t for t in f.targets if t not in known]:
        return Result("firewalls", title, "failed", f"Not in {scope.name}: {', '.join(missing)}.")
    reached = where.firewalls(rule) if rule else [x for x in below if not f.targets or x.external_id in f.targets]
    off = [x.hostname for x in reached if not x.connected]
    if off:
        return Result(
            "firewalls", title, "warning", f"Not connected to Panorama: {', '.join(off)}.",
            "The change cannot reach these until they are back, and does not count as done before that.",
        )  # fmt: skip
    environments = {x.environment for x in reached if x.environment}
    if environments and f.environment not in environments:
        return Result(
            "firewalls", title, "warning", f"The firewalls are marked as {', '.join(sorted(environments))}, "
            f"the request says {f.environment}.",
        )  # fmt: skip
    return Result("firewalls", title, "passed", f"{len(reached)} firewalls in {scope.name}, all connected.")


def _other_requests(db: Session, f: Fields, change_id: Any) -> Result:
    title, c = "Other requests", ChangeRequest
    stmt = select(c).where(c.status.in_(ACTIVE), c.id != change_id if change_id else c.id.is_not(None))
    if f.rule_id:
        if other := db.scalars(stmt.where(c.rule_id == f.rule_id)).unique().first():
            return Result("requests", title, "failed", f"{other.code} is already changing this rule.")
    else:
        same = stmt.where(
            c.change_type == "add", c.scope_id == f.scope_id, c.sources == f.sources, c.protocol == f.protocol,
            c.destinations == f.destinations, c.ports == f.ports,
        )  # fmt: skip
        if other := db.scalars(same).unique().first():
            return Result("requests", title, "failed", f"{other.code} already asks for the same access.")
    return Result("requests", title, "passed", "No other open request asks for this.")


def _existing(rule: PolicyRule, f: Fields) -> list[Result]:
    found = []
    if rule.removed_at is not None:
        return [Result("rule", "Existing rule", "failed", f"{rule.name} was removed from Panorama.")]
    if rule.kind != "security" or rule.rulebase == "local":
        return [Result("rule", "Existing rule", "failed", "Only security rules on Panorama can be changed here.")]
    if f.change_type == "disable" and not rule.enabled:
        return [Result("rule", "Existing rule", "failed", f"{rule.name} is already disabled.")]
    if f.change_type == "modify" and (rule.negate_source or rule.negate_destination):
        return [
            Result(
                "rule", "Existing rule", "failed", f"{rule.name} matches everything except its addresses.",
                "New addresses would mean the opposite of what they say. Request a new rule instead.",
            )
        ]  # fmt: skip
    if f.change_type in ("disable", "remove"):
        if rule.action != "allow":
            found.append(
                Result(
                    "rule", "Existing rule", "warning",
                    f"{rule.name} blocks traffic. Without it, that traffic may pass.",
                    "Check which rule decides about this traffic afterwards.",
                )
            )  # fmt: skip
        if rule.last_hit_at and utcnow() - rule.last_hit_at < _IN_USE:
            found.append(
                Result(
                    "usage", "Use of the rule", "warning",
                    f"The rule is in use. Last hit on {rule.last_hit_at:%d %b %Y}.",
                    "Make sure that nobody needs this traffic any more.",
                )
            )  # fmt: skip
        else:
            seen = f"Last hit on {rule.last_hit_at:%d %b %Y}." if rule.last_hit_at else "The counter shows no hit."
            found.append(
                Result(
                    "usage", "Use of the rule", "info", seen,
                    "A counter alone does not prove that a rule is not needed. Ask the application owner.",
                )
            )  # fmt: skip
        if f.change_type == "remove" and rule.enabled:
            found.append(
                Result(
                    "remove", "Removing at once", "info", "The rule is still active.",
                    "Disabling it first and removing it later is easier to undo.",
                )
            )  # fmt: skip
    return found or [Result("rule", "Existing rule", "passed", f"{rule.name} is active on Panorama.")]


def _zones(db: Session, f: Fields, scope: Scope, where: Where) -> Result:
    title = "Security zones"
    if not f.source_zones or not f.destination_zones:
        return Result("zones", title, "failed", "Source and destination zone are needed.")
    both = [*f.source_zones, *f.destination_zones]
    if bad := [z for z in both if z != "any" and not _NAME.match(z)]:
        return Result("zones", title, "failed", f"Not a zone name: {', '.join(bad)}.")
    known: set[str] = set()
    rows = select(PolicyRule.source_zones, PolicyRule.destination_zones).where(
        PolicyRule.scope_id.in_(where.chain(scope.id)), PolicyRule.removed_at.is_(None)
    )
    for a, b in db.execute(rows):
        known |= {*a, *b}
    if unknown := sorted({z for z in both if z != "any" and z not in known}):
        return Result(
            "zones", title, "warning", f"No rule of {scope.name} uses these zones: {', '.join(unknown)}.",
            f"Check the spelling. Known zones: {', '.join(sorted(known - {'any'})) or 'none'}.",
        )  # fmt: skip
    internet = {z.strip().lower() for z in settings.get_value(db, "assessment.internet_zones").split(",")}
    for side, zones, addresses in (
        ("source", f.source_zones, f.sources),
        ("destination", f.destination_zones, f.destinations),
    ):
        private = [a for a in addresses if a != "any" and "-" not in a and address_range(a) and _private(a)]
        if private and all(z.lower() in internet for z in zones):
            return Result(
                "zones", title, "warning",
                f"The {side} zone {', '.join(zones)} faces the internet, but {', '.join(private[:3])} is private.",
                "Check the zone. Traffic from the wrong side never matches the rule.",
            )  # fmt: skip
    if "any" in both:
        return Result("zones", title, "warning", "A zone is any.", "Name the zones, so the rule opens one path only.")
    if set(f.source_zones) & set(f.destination_zones):
        return Result("zones", title, "info", "Source and destination share a zone. That is allowed.")
    return Result("zones", title, "passed", f"{', '.join(f.source_zones)} to {', '.join(f.destination_zones)}")


def _private(value: str) -> bool:
    return ip_network(value.strip(), strict=False).is_private


def _against_policy(
    db: Session, f: Fields, scope: Scope, rule: PolicyRule | None, where: Where, application: BusinessApplication
) -> list[Result]:
    chain = tuple(where.chain(scope.id))
    loaded = [x for x, _ in assessment.load_facts(db, where) if x.kind == "security" and x.enabled]
    service = "application-default" if f.protocol == "icmp" else f"{f.protocol}/{f.ports}"
    reached = where.firewalls(rule) if rule else [
        x for x in where.below.get(scope.id, []) if not f.targets or x.external_id in f.targets
    ]  # fmt: skip
    mine = next((x for x in loaded if rule is not None and x.id == rule.id), None)
    new = RuleFacts(
        id="new", name="The requested access", scope=scope.name, chain=chain, order=mine.order if mine else "",
        source_zones=frozenset(f.source_zones or ["any"]), destination_zones=frozenset(f.destination_zones or ["any"]),
        sources=tuple(f.sources), destinations=tuple(f.destinations),
        source_text=lambda: ranges_of(f.sources), destination_text=lambda: ranges_of(f.destinations),
        port_text=lambda: [(None, None)] if f.protocol == "icmp" else ports_of(f.protocol or "tcp", f.ports),
        applications=frozenset(f.applications or ["any"]), services=frozenset({service}),
        action=rule.action if rule else "allow", description=f.business_justification, owner=application.name,
        firewalls=tuple(x.hostname for x in reached), targets=frozenset(f.targets),
    )  # fmt: skip
    others = [x for x in loaded if x is not mine and x.chain[0] in chain]
    results = _overlaps(new, others, scope, is_new=rule is None) if new.action == "allow" else []
    results += _broad(db, new)
    return results


def _overlaps(new: RuleFacts, others: list[RuleFacts], scope: Scope, *, is_new: bool) -> list[Result]:
    found: list[Result] = []
    # Character 13 of the order tells the rulebase: 0 is evaluated first.
    earlier = sorted(
        (x for x in others if x.order[13] == "0" and (is_new or x.order < new.order)), key=lambda x: x.order
    )
    decides = next((x for x in earlier if covers(x, new)), None)
    if decides and decides.action == "allow":
        found.append(
            Result(
                "duplicate", "Existing access", "failed", f"{decides.name} in {decides.scope} already allows this.",
                "No change is needed. If the traffic is blocked, look at the log first.",
            )
        )  # fmt: skip
    elif decides and (decides.chain[0] != scope.id or not is_new):
        found.append(
            Result(
                "conflict", "Rule conflicts", "failed",
                f"{decides.name} in {decides.scope} blocks this and is evaluated first.",
                "The new rule would have no effect. The blocking rule has to change first.",
            )
        )  # fmt: skip
    elif decides:
        found.append(
            Result(
                "conflict", "Rule conflicts", "warning", f"{decides.name} blocks this today.",
                "The new rule would be placed before it. Make sure that the block is not on purpose.",
            )
        )  # fmt: skip
    if not found:
        found.append(Result("duplicate", "Existing access", "passed", "No existing rule allows all of this already."))
    if not any(r.code == "conflict" for r in found):
        found.append(Result("conflict", "Rule conflicts", "passed", "No earlier rule blocks all of this traffic."))
    inside = [x.name for x in others if x.action == "allow" and x.chain[0] == scope.id and covers(new, x)]
    if inside:
        listed = ", ".join(inside[:5]) + (f" and {len(inside) - 5} more" if len(inside) > 5 else "")
        found.append(
            Result(
                "wider", "Narrower rules", "info", f"The requested access includes what these rules allow: {listed}.",
                "Check whether they are still needed afterwards.",
            )
        )  # fmt: skip
    return found


def _broad(db: Session, new: RuleFacts) -> list[Result]:
    context = Context(
        now=utcnow(),
        internet_zones=frozenset(
            z.strip().lower() for z in settings.get_value(db, "assessment.internet_zones").split(",") if z.strip()
        ),
    )
    found = []
    for c in assessment.configured(db):
        if c.check.code not in _BROAD or not c.enabled:
            continue
        answer = c.check.run(replace(new, order="1"), context, c.params)
        if isinstance(answer, Detection):
            # The same checks and limits as for existing rules, so nothing is approved that would be a finding.
            worst = c.severity == "critical"
            found.append(
                Result(
                    c.check.code, c.check.title, "failed" if worst else "warning", answer.reason, c.check.remediation
                )
            )
    return found or [Result("broad", "Breadth of the access", "passed", "No security check objects to this access.")]
