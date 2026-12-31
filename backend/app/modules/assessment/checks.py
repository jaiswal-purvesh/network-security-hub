"""The security checks. Each one stands alone: its own function, parameters, default severity and advice."""

from collections.abc import Callable
from datetime import timedelta
from typing import Annotated, Any

from pydantic import Field, StringConstraints, field_validator

from app.modules.assessment.domain import (
    Check,
    Context,
    Detection,
    NoParams,
    RuleFacts,
    Severity,
    Undecided,
    covers,
    open_to_internet,
    overlaps,
    prefix_size,
    usage,
    v4_size,
)
from app.modules.policies.domain import port_ranges

CHECKS: dict[str, Check] = {}
Run = Callable[..., Detection | Undecided | None]
Prefix = Annotated[int, Field(ge=1, le=32)]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=60)]


def check(
    code: str, title: str, *, category: str, severity: Severity, description: str, remediation: str,
    params: type[NoParams] = NoParams,
) -> Callable[[Run], Run]:  # fmt: skip
    def register(run: Run) -> Run:
        CHECKS[code] = Check(code, title, category, severity, description, remediation, params, run)
        return run

    return register


def _names(values: Any, limit: int = 8) -> str:
    listed = sorted(values) if isinstance(values, frozenset) else list(values)
    more = f" and {len(listed) - limit} more" if len(listed) > limit else ""
    return ", ".join("Any" if v == "any" else v for v in listed[:limit]) + more


def _traffic(r: RuleFacts) -> list[tuple[str, str]]:
    return [
        ("Source", f"{_names(r.sources)} (zone {_names(r.source_zones)})"),
        ("Destination", f"{_names(r.destinations)} (zone {_names(r.destination_zones)})"),
        ("Application", _names(r.applications)),
        ("Service", _names(r.services)),
    ]


def _list(words: list[str]) -> str:
    """destination is; application and service are"""
    return f"{' and '.join(words)} {'is' if len(words) == 1 else 'are'}"


def _both_any(r: RuleFacts) -> bool:
    return r.any_source and r.any_destination


# -- exposure


@check(
    "any-any", "Any-to-any rule", category="Exposure", severity="critical",
    description="An enabled allow rule whose source and destination are both unrestricted.",
    remediation="Find out from the traffic log which connections the rule carries. Create specific rules for them, "
    "confirm that they take the traffic, and then narrow or replace this rule.",
)  # fmt: skip
def any_any(r: RuleFacts, _: Context, __: NoParams) -> Detection | None:
    if not r.active_allow or not _both_any(r):
        return None
    return Detection("The rule allows traffic from any address to any address.", _traffic(r))


@check(
    "inbound-unrestricted", "Unrestricted inbound access", category="Exposure", severity="critical",
    description="Any internet address may connect, and the destination, the application or the service is open too. "
    "A public website on a fixed port is not reported.",
    remediation="Limit the destination to the published servers, and name the application and the service. "
    "Limit the source too when the users are known.",
)  # fmt: skip
def inbound(r: RuleFacts, ctx: Context, _: NoParams) -> Detection | None:
    if not r.active_allow or not ctx.from_internet(r) or not open_to_internet(r.source):
        return None
    wide = [
        name
        for name, found in (
            ("destination", r.any_destination), ("application", r.any_application), ("service", r.any_service),
        )
        if found
    ]  # fmt: skip
    if not wide:
        return None
    return Detection(f"The internet can connect, and the {_list(wide)} not restricted.", _traffic(r))


@check(
    "outbound-unrestricted", "Unrestricted outbound access", category="Exposure", severity="high",
    description="Traffic to any internet address is allowed with any application or any service.",
    remediation="Allow only the applications that are needed, with application-default ports. "
    "Give servers a list of the destinations they need.",
)  # fmt: skip
def outbound(r: RuleFacts, ctx: Context, _: NoParams) -> Detection | None:
    if not r.active_allow or not ctx.to_internet(r) or not open_to_internet(r.destination):
        return None
    wide = [n for n, found in (("application", r.any_application), ("service", r.any_service)) if found]
    if not wide:
        return None
    return Detection(f"Any internet address can be reached, and the {_list(wide)} not restricted.", _traffic(r))


def _public_login(r: RuleFacts, ctx: Context, p: "LoginParams", what: str) -> Detection | None:
    if not r.active_allow or not ctx.from_internet(r) or not open_to_internet(r.source):
        return None
    named = sorted(r.applications & set(p.applications))
    ports = [x for t in p.ports for x in port_ranges(t) or ()]
    if named:
        how = f"The application {', '.join(named)} is allowed"
    elif r.any_application and (overlaps(r.ports, ports) or "application-default" in r.services):
        how = f"Every application is allowed on port {', '.join(p.ports)}"
    else:
        return None  # App-ID stops a login on this port when the rule names other applications only
    return Detection(f"{what} is open to the internet.", [("How", how), *_traffic(r)])


def _only_ports(value: list[str]) -> list[str]:
    for port in value:
        if port_ranges(port) is None:
            raise ValueError(f"{port} is not a port. Use tcp/22 or 3389.")
    return value


class LoginParams(NoParams):
    applications: Annotated[list[Name], Field(max_length=20)]
    ports: Annotated[list[Name], Field(min_length=1, max_length=20)]

    _valid = field_validator("ports")(_only_ports)


class SshParams(LoginParams):
    applications: Annotated[list[Name], Field(max_length=20)] = ["ssh"]
    ports: Annotated[list[Name], Field(min_length=1, max_length=20)] = ["tcp/22"]


class RdpParams(LoginParams):
    applications: Annotated[list[Name], Field(max_length=20)] = ["ms-rdp"]
    ports: Annotated[list[Name], Field(min_length=1, max_length=20)] = ["tcp/3389", "udp/3389"]


_LOGIN_ADVICE = (
    "Close the access from the internet. Let administrators come in through a VPN or a bastion host with "
    "multi-factor authentication. If that takes time, limit the source to known addresses now."
)


@check(
    "public-ssh", "SSH open to the internet", category="Exposure", severity="critical", params=SshParams,
    description="SSH can be reached from the internet, by application name or by port.", remediation=_LOGIN_ADVICE,
)  # fmt: skip
def public_ssh(r: RuleFacts, ctx: Context, p: SshParams) -> Detection | None:
    return _public_login(r, ctx, p, "SSH")


@check(
    "public-rdp", "RDP open to the internet", category="Exposure", severity="critical", params=RdpParams,
    description="Remote Desktop can be reached from the internet, by application name or by port.",
    remediation=_LOGIN_ADVICE,
)  # fmt: skip
def public_rdp(r: RuleFacts, ctx: Context, p: RdpParams) -> Detection | None:
    return _public_login(r, ctx, p, "Remote Desktop")


# -- scope


class BroadParams(NoParams):
    widest_allowed_prefix: Prefix = 16


def _broad(names: tuple[str, ...], size: int, everything: bool, p: BroadParams, side: str) -> Detection | None:
    if size <= prefix_size(p.widest_allowed_prefix):
        return None
    amount = "every address" if everything else f"{size:,} IPv4 addresses"
    return Detection(
        f"The {side} is wider than a /{p.widest_allowed_prefix} network.",
        [
            (side.capitalize(), _names(names)),
            ("Size", f"{amount}. The limit is {prefix_size(p.widest_allowed_prefix):,}"),
        ],
    )


@check(
    "broad-source", "Broad source range", category="Scope", severity="medium", params=BroadParams,
    description="An allow rule accepts more source addresses than the limit. Rules that let the internet in are "
    "left to the inbound checks, because a public service has to accept any source.",
    remediation="Replace the range with the networks that really need the access.",
)  # fmt: skip
def broad_source(r: RuleFacts, ctx: Context, p: BroadParams) -> Detection | None:
    if not r.active_allow or _both_any(r) or (ctx.from_internet(r) and open_to_internet(r.source)):
        return None
    return _broad(r.sources, v4_size(r.source), r.any_source, p, "source")


@check(
    "broad-destination", "Broad destination range", category="Scope", severity="medium", params=BroadParams,
    description="An allow rule reaches more destination addresses than the limit. Rules towards the internet are "
    "left to the outbound check.",
    remediation="Replace the range with the servers or networks that the source has to reach.",
)  # fmt: skip
def broad_destination(r: RuleFacts, ctx: Context, p: BroadParams) -> Detection | None:
    if not r.active_allow or _both_any(r) or (ctx.to_internet(r) and open_to_internet(r.destination)):
        return None
    return _broad(r.destinations, v4_size(r.destination), r.any_destination, p, "destination")


class ServiceParams(NoParams):
    applications: Annotated[list[Name], Field(max_length=60)] = [
        "telnet", "ftp", "tftp", "rsh", "rlogin", "rexec", "vnc", "snmpv1", "snmpv2", "netbios-ns", "netbios-dg",
        "netbios-ss", "ms-ds-smbv1", "finger",
    ]  # fmt: skip
    ports: Annotated[list[Name], Field(max_length=60)] = [
        "tcp/21", "tcp/23", "udp/69", "tcp/79", "tcp/512-514", "tcp/5900-5903",
    ]  # fmt: skip

    _valid = field_validator("ports")(_only_ports)


@check(
    "unnecessary-service", "Unsafe or outdated service", category="Services", severity="high", params=ServiceParams,
    description="The rule names a service from the list of those that are unsafe or no longer needed, such as Telnet "
    "or FTP. Rules that allow every service are left to the check for excessive permissions.",
    remediation="Move to a secure replacement, such as SSH for Telnet and SFTP for FTP, and take the service out of "
    "the rule.",
)  # fmt: skip
def unnecessary_service(r: RuleFacts, _: Context, p: ServiceParams) -> Detection | None:
    if not r.active_allow or (r.any_application and r.any_service):
        return None
    found = sorted(r.applications & set(p.applications))
    # Without an application name the port decides. With one, App-ID does.
    if r.any_application:
        found += [t for t in p.ports if overlaps(r.ports, port_ranges(t) or [])]
    if not found:
        return None
    return Detection(f"The rule allows {', '.join(found)}.", _traffic(r))


class ExcessiveParams(NoParams):
    most_ports: Annotated[int, Field(ge=1, le=65535)] = 1000


@check(
    "excessive-permissions", "Potentially excessive permissions", category="Scope", severity="high",
    params=ExcessiveParams,
    description="Any application on any service, or any application on more ports than the limit, between limited "
    "addresses.",
    remediation="Look up in the traffic log which applications use the rule. Name them, and set the service to "
    "application-default.",
)  # fmt: skip
def excessive(r: RuleFacts, _: Context, p: ExcessiveParams) -> Detection | None:
    if not r.active_allow or not r.any_application or _both_any(r):
        return None
    if r.any_service:
        return Detection("The rule allows every application on every port.", _traffic(r))
    count = sum(b - a for a, b in r.ports if a is not None and b is not None)
    if count <= p.most_ports:
        return None
    return Detection(
        f"The rule allows every application on more than {p.most_ports:,} ports.",
        [("Ports", f"{count:,}"), *_traffic(r)],
    )


# -- documentation


@check(
    "no-description", "No description", category="Documentation", severity="low",
    description="An enabled rule without a description.",
    remediation="Add a description on Panorama that says what the rule is for and which change created it.",
)  # fmt: skip
def no_description(r: RuleFacts, _: Context, __: NoParams) -> Detection | None:
    if not r.enabled or r.description.strip():
        return None
    return Detection("The rule has no description.", [("Description", "Empty")])


@check(
    "no-owner", "No application owner", category="Documentation", severity="low",
    description="An enabled rule for which the Hub knows no owner.",
    remediation="Find the team that depends on the rule and enter it as the rule owner in the Hub.",
)  # fmt: skip
def no_owner(r: RuleFacts, _: Context, __: NoParams) -> Detection | None:
    if not r.enabled or r.owner:
        return None
    return Detection(
        "Nobody is recorded as the owner.",
        [("Rule owner", "Not set"), ("Application name", r.application_name or "Not set")],
    )


def _ticket(r: RuleFacts, ctx: Context) -> str | None:
    words = f"{r.description} {' '.join(r.tags)}".replace(",", " ").replace(";", " ").replace(":", " ").split()
    for word in words:
        for prefix in ctx.ticket_prefixes:
            if word.upper().startswith(prefix) and word[len(prefix) :].strip("-#.()").isdigit():
                return word
    return None


@check(
    "no-justification", "No business justification", category="Documentation", severity="low",
    description="An enabled rule without a business justification in the Hub and without a ticket number in its "
    "description or tags.",
    remediation="Enter the business reason in the Hub, or add the number of the approved change to the description.",
)  # fmt: skip
def no_justification(r: RuleFacts, ctx: Context, _: NoParams) -> Detection | None:
    if not r.enabled or r.business_justification or _ticket(r, ctx):
        return None
    return Detection(
        "There is no business justification and no ticket number.",
        [("Justification in the Hub", "Not set"), ("Description", r.description or "Empty"),
         ("Ticket numbers looked for", ", ".join(ctx.ticket_prefixes) or "None")],
    )  # fmt: skip


# -- lifecycle


@check(
    "expired", "Expired rule", category="Lifecycle", severity="high",
    description="An enabled rule whose expiry date in the Hub has passed.",
    remediation="Ask the owner whether the access is still needed. If so, set a new date with a new approval. "
    "If not, disable the rule through a change.",
)  # fmt: skip
def expired(r: RuleFacts, ctx: Context, _: NoParams) -> Detection | None:
    if not r.enabled or not r.expires_on or r.expires_on >= ctx.today:
        return None
    return Detection(
        f"The expiry date {r.expires_on.isoformat()} has passed and the rule is still enabled.",
        [("Expiry date", r.expires_on.isoformat()), ("Rule owner", r.owner or "Not set")],
    )


@check(
    "disabled", "Disabled rule", category="Lifecycle", severity="info",
    description="A disabled rule that is still in the rulebase.",
    remediation="Ask the owner whether the rule is needed again. If not, plan its removal through a change.",
)  # fmt: skip
def disabled(r: RuleFacts, _: Context, __: NoParams) -> Detection | None:
    if r.enabled:
        return None
    return Detection(
        "The rule is disabled and has no effect.", [("Status", "Disabled"), ("Description", r.description or "Empty")]
    )


def _compare(r: RuleFacts, other: RuleFacts) -> list[tuple[str, str]]:
    return [
        ("Earlier rule", f"{other.name} in {other.scope}, action {other.action}"),
        ("This rule", f"{r.name} in {r.scope}, action {r.action}"),
        *((f"{label} of the earlier rule", value) for label, value in _traffic(other)),
        *_traffic(r),
    ]


def _is_duplicate(r: RuleFacts, other: RuleFacts) -> bool:
    return other.action == r.action and covers(r, other)


@check(
    "duplicate", "Duplicate rule", category="Lifecycle", severity="low",
    description="An earlier rule matches exactly the same traffic with the same action, whatever the names of the "
    "objects are.",
    remediation="Compare logging and security profiles of both rules, keep one of them, and plan the removal of the "
    "other through a change.",
)  # fmt: skip
def duplicate(r: RuleFacts, ctx: Context, _: NoParams) -> Detection | None:
    other = ctx.hidden_by(r)
    if other is None or not _is_duplicate(r, other):
        return None
    evidence = _compare(r, other)
    if other.security_profile != r.security_profile:
        evidence.append(
            ("Security profiles differ", f"{other.security_profile or 'None'} and {r.security_profile or 'None'}")
        )
    return Detection(f"{other.name} already matches the same traffic with the same action.", evidence)


@check(
    "shadowed", "Shadowed rule", category="Lifecycle", severity="medium",
    description="One earlier rule matches all traffic of this rule on every firewall that receives it, so this rule "
    "is never used. A rule that only several earlier rules cover together is not reported.",
    remediation="With the same action, plan the removal of this rule. With a different action, find out which result "
    "is intended, because the firewall does not do what this rule says. Then move or correct it.",
)  # fmt: skip
def shadowed(r: RuleFacts, ctx: Context, _: NoParams) -> Detection | None:
    other = ctx.hidden_by(r)
    if other is None or _is_duplicate(r, other):
        return None
    effect = (
        "with the same action" if other.action == r.action else f"with the action {other.action} instead of {r.action}"
    )
    return Detection(f"{other.name} already matches all of its traffic, {effect}.", _compare(r, other))


class ZeroHitParams(NoParams):
    days: Annotated[int, Field(ge=7, le=365)] = 90


@check(
    "zero-hit", "No hits", category="Usage", severity="low", params=ZeroHitParams,
    description="An enabled rule for which every firewall proves that nothing matched it for the set number of days. "
    "A recent counter reset, a new rule or a firewall without a reading prevents the finding.",
    remediation="Do not remove the rule because of this number alone. Ask the owner about rare uses, such as disaster "
    "recovery, year-end work or audits. Check the traffic log for the period. If nobody needs it, disable it "
    "through a change, wait for a full business cycle, and only then plan the removal.",
)  # fmt: skip
def zero_hit(r: RuleFacts, ctx: Context, p: ZeroHitParams) -> Detection | Undecided | None:
    if not r.enabled:
        return None
    u = usage(r, ctx.now)
    if u.last_hit_at and ctx.now - u.last_hit_at < timedelta(days=p.days):
        return None
    if not u.unused_for(p.days, ctx.now):
        return Undecided()  # a silent firewall or a reset counter is no sign of use
    return Detection(
        f"No firewall counted a hit in the last {p.days} days.",
        [
            ("Last hit", u.last_hit_at.date().isoformat() if u.last_hit_at else "None recorded"),
            ("History", "Used before" if u.state == "previously_used" else "Never used since counting started"),
            ("Counting since", u.counting_since.date().isoformat() if u.counting_since else "Unknown"),
            ("Telemetry", f"All {len(r.firewalls)} firewalls gave a reading"),
            ("Traffic log", "On" if r.logs_traffic else "Off. There is no log to confirm the counter with"),
            ("Dependencies", f"Application {r.application_name}" if r.application_name else "No application is "
             "recorded, so nobody has confirmed that nothing depends on the rule"),
        ],
    )  # fmt: skip
