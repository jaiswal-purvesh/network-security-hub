"""Every detection rule: what it must find, and what it must leave alone."""

from datetime import UTC, date, datetime, timedelta

import pytest
from pydantic import ValidationError

from app.modules.assessment.checks import CHECKS
from app.modules.assessment.domain import (
    Context,
    Counter,
    RuleFacts,
    Undecided,
    contains,
    intersect,
    open_to_internet,
    usage,
)
from app.modules.policies.domain import address_range, complement, merge, port_ranges

NOW = datetime(2026, 12, 31, 12, tzinfo=UTC)
ANY = [(None, None)]


def ago(days):
    return NOW - timedelta(days=days)


def addresses(*names):
    return ANY if "any" in names else merge(address_range(n) for n in names)


def rule(name="R", *, src=("any",), dst=("any",), app=("any",), svc=("any",), zones="trust>dc", **more):
    source, destination = zones.split(">")
    explicit = [p for s in svc if s not in ("any", "application-default") for p in port_ranges(s)]
    return RuleFacts(
        id=name, name=name, sources=tuple(src), destinations=tuple(dst),
        source_zones=frozenset(source.split(",")), destination_zones=frozenset(destination.split(",")),
        source_text=lambda: addresses(*src), destination_text=lambda: addresses(*dst),
        port_text=lambda: ANY if "any" in svc else merge(explicit),
        applications=frozenset(app), services=frozenset(svc),
        **{"unresolved_services": ("application-default",) if "application-default" in svc else ()} | more,
    )  # fmt: skip


def find(code, r, *others, now=NOW, **params):
    c = CHECKS[code]
    return c.run(r, Context(now=now, rules=[*others, r]), c.params.model_validate(params))


HOST, NET, WIDE = ("10.1.1.5",), ("10.1.0.0/24",), ("10.0.0.0/8",)
OFF = {"enabled": False}
DENY = {"action": "deny"}
SSL = {"app": ("ssl",), "svc": ("tcp/443",)}


def test_every_requested_check_exists():
    assert set(CHECKS) == {
        "any-any", "inbound-unrestricted", "outbound-unrestricted", "public-ssh", "public-rdp", "broad-source",
        "broad-destination", "unnecessary-service", "no-description", "no-owner", "no-justification", "expired",
        "disabled", "duplicate", "shadowed", "zero-hit", "excessive-permissions",
    }  # fmt: skip
    for c in CHECKS.values():
        assert c.description and c.remediation and c.params()


# code, a rule that must be found, rules that must not
CASES = {
    "any-any": (
        [rule(), rule(src=("0.0.0.0/0",), dst=("0.0.0.0/1", "128.0.0.0/1"), **SSL)],
        [rule(src=NET), rule(dst=NET), rule(**OFF), rule(**DENY), rule(kind="nat", action=None)],
    ),
    "inbound-unrestricted": (
        [
            rule(zones="untrust>dmz", dst=HOST),
            rule(zones="untrust>dmz", **SSL),
            rule(zones="Internet>dmz", dst=HOST, app=("ms-rdp",)),
            rule(zones="any>any", dst=HOST),
        ],
        [
            rule(zones="untrust>dmz", dst=HOST, **SSL),  # a public website
            rule(zones="untrust>dmz", src=("203.0.113.0/24",), dst=HOST),
            rule(zones="untrust>dmz", src=WIDE, dst=HOST),  # private addresses do not come from the internet
            rule(zones="trust>dmz", dst=HOST),
            rule(zones="untrust>dmz", dst=HOST, **DENY),
        ],
    ),
    "outbound-unrestricted": (
        [rule(zones="trust>untrust", src=NET), rule(zones="trust>untrust", src=NET, app=("ssl",))],
        [
            rule(zones="trust>untrust", src=NET, app=("ssl",), svc=("application-default",)),
            rule(zones="trust>untrust", src=NET, dst=("198.51.100.7",)),
            rule(zones="trust>dc", src=NET),
        ],
    ),
    "public-ssh": (
        [
            rule(zones="untrust>dmz", dst=HOST, app=("ssh",), svc=("tcp/22",)),
            rule(zones="untrust>dmz", dst=HOST, app=("ssh",), svc=("tcp/8022",)),  # another port is still SSH
            rule(zones="untrust>dmz", dst=HOST, svc=("tcp/20-30",)),
            rule(zones="untrust>dmz", dst=HOST, svc=("application-default",)),
            rule(zones="untrust>dmz", dst=HOST),
        ],
        [
            rule(zones="untrust>dmz", dst=HOST, app=("ssl",), svc=("tcp/22",)),  # App-ID allows no SSH
            rule(zones="untrust>dmz", dst=HOST, svc=("tcp/443",)),
            rule(zones="untrust>dmz", src=("198.51.100.0/28",), dst=HOST, app=("ssh",)),
            rule(zones="trust>dmz", dst=HOST, app=("ssh",)),
            rule(zones="untrust>dmz", dst=HOST, app=("ssh",), **OFF),
        ],
    ),
    "public-rdp": (
        [rule(zones="untrust>dmz", dst=HOST, app=("ms-rdp",)), rule(zones="untrust>dmz", dst=HOST, svc=("3389",))],
        [rule(zones="untrust>dmz", dst=HOST, app=("ssh",)), rule(zones="untrust>dmz", dst=HOST, svc=("tcp/3388",))],
    ),
    "broad-source": (
        [rule(src=WIDE, dst=HOST), rule(dst=HOST), rule(src=("10.0.0.0/16", "10.1.0.1"), dst=HOST)],
        [
            rule(src=("10.0.0.0/16",), dst=HOST),
            rule(src=("10.0.0.0/16", "10.0.5.0/24"), dst=HOST),  # the second lies inside the first
            rule(zones="untrust>dmz", dst=HOST),
            rule(),  # reported as any-to-any
            rule(src=WIDE, dst=HOST, **DENY),
        ],
    ),
    "broad-destination": (
        [rule(src=HOST, dst=WIDE), rule(src=HOST)],
        [rule(src=HOST, dst=NET), rule(src=HOST, zones="trust>untrust"), rule(src=HOST, dst=("2001:db8::/32",))],
    ),
    "unnecessary-service": (
        [rule(src=NET, dst=HOST, app=("telnet",)), rule(src=NET, dst=HOST, svc=("tcp/20-25",))],
        [
            rule(src=NET, dst=HOST, **SSL),
            rule(src=NET, dst=HOST, app=("ssl",), svc=("tcp/23",)),
            rule(src=NET, dst=HOST),  # left to excessive-permissions
        ],
    ),
    "excessive-permissions": (
        [
            rule(src=NET, dst=HOST),
            rule(src=NET, dst=HOST, svc=("tcp/1-65535",)),
            rule(src=NET, dst=HOST, svc=("tcp/1-2000",)),
        ],
        [rule(src=NET, dst=HOST, app=("ssl",)), rule(src=NET, dst=HOST, svc=("tcp/443",)), rule()],
    ),
    "no-description": (
        [rule(), rule(description="  "), rule(kind="nat", action=None)],
        [rule(description="x"), rule(**OFF)],
    ),
    "no-owner": ([rule(), rule(application_name="Payments")], [rule(owner="Team"), rule(**OFF)]),
    "no-justification": (
        [rule(), rule(description="CHGNOTHING"), rule(description="exchange 0040112")],
        [
            rule(business_justification="Payroll"),
            rule(description="Payments, CHG0040112"),
            rule(description="ref (x): RITM-123."),
            rule(tags=("INC0012",)),
            rule(**OFF),
        ],
    ),
    "expired": (
        [rule(expires_on=date(2026, 12, 30))],
        [rule(expires_on=date(2026, 12, 31)), rule(), rule(expires_on=date(2026, 1, 1), **OFF)],
    ),
    "disabled": ([rule(**OFF)], [rule()]),
}  # fmt: skip


@pytest.mark.parametrize(("code", "r"), [(c, r) for c, (hit, _) in CASES.items() for r in hit])
def test_finds(code, r):
    found = find(code, r)
    assert found and found.reason.endswith(".") and found.evidence
    assert all(label and value for label, value in found.evidence)


@pytest.mark.parametrize(("code", "r"), [(c, r) for c, (_, miss) in CASES.items() for r in miss])
def test_leaves_alone(code, r):
    assert find(code, r) is None


def test_parameters_change_the_outcome():
    r = rule(src=("10.1.0.0/20",), dst=HOST)
    assert find("broad-source", r) is None and find("broad-source", r, widest_allowed_prefix=24)
    telnet = rule(src=NET, dst=HOST, app=("telnet",))
    assert find("unnecessary-service", telnet, applications=["ftp"]) is None
    for bad in ({"widest_allowed_prefix": 0}, {"unknown": 1}):
        with pytest.raises(ValidationError):
            CHECKS["broad-source"].params.model_validate(bad)
    with pytest.raises(ValidationError):
        CHECKS["public-ssh"].params.model_validate({"ports": ["ssh"]})


def test_internet_zones_come_from_the_settings():
    r = rule(zones="outside-isp1>dmz", dst=HOST)
    c = CHECKS["inbound-unrestricted"]
    assert c.run(r, Context(now=NOW), c.params()) is None
    assert c.run(r, Context(now=NOW, internet_zones=frozenset({"outside-isp1"})), c.params())


# -- duplicate and shadowed


def first(**kw):
    return rule("FIRST", order="1", **kw)


def second(**kw):
    return rule("SECOND", order="2", **kw)


WEB = {"src": NET, "dst": HOST} | SSL


def test_duplicate_is_about_the_traffic_not_the_names():
    a, b = first(**WEB), second(**WEB | {"src": ("10.1.0.0/25", "10.1.0.128/25")})
    found = find("duplicate", b, a)
    assert "FIRST" in found.reason and find("shadowed", b, a) is None
    assert find("duplicate", a, b) is None  # only the later one is reported
    differ = second(**WEB, security_profile="Group: X")
    assert any("profiles differ" in label for label, _ in find("duplicate", differ, a).evidence)


def test_shadowed_by_a_wider_rule():
    a = first(src=WIDE, dst=NET, app=("ssl", "web-browsing"), svc=("tcp/443,8443",))
    b = second(src=("10.9.0.0/16",), dst=("10.1.0.7",), **SSL)
    assert "same action" in find("shadowed", b, a).reason and find("duplicate", b, a) is None
    block = first(src=WIDE, **DENY)
    assert "action deny instead of allow" in find("shadowed", b, block).reason


def test_same_traffic_with_the_opposite_action_is_shadowed_not_duplicate():
    a, b = first(**WEB, **DENY), second(**WEB)
    assert find("shadowed", b, a) and find("duplicate", b, a) is None


@pytest.mark.parametrize(
    "earlier",
    [
        first(**WEB, **OFF),
        first(**WEB | {"zones": "guest>dc"}),
        first(**WEB | {"app": ("web-browsing",)}),
        first(**WEB | {"svc": ("tcp/8443",)}),
        first(**WEB | {"src": ("10.1.0.0/25",)}),
        first(**WEB, conditions=(("source-user", "admins"),)),
        first(**WEB, rule_type="intrazone"),
        first(**WEB, targets=frozenset({"S1"}), firewalls=("OTHER",)),
        first(**WEB, kind="nat"),
        rule("OTHER-GROUP", order="1", chain=("DG2",), **WEB),
        rule("LATER", order="3", src=WIDE),
        first(src=WIDE, negated=True, unresolved_addresses=("FQDN",)),
        first(**WEB | {"svc": ("application-default",)}),
    ],
    ids=lambda r: r.name + str(sorted(r.services)) + str(r.enabled),
)
def test_not_hidden_when_anything_differs(earlier):
    assert find("shadowed", second(**WEB), earlier) is None
    assert find("duplicate", second(**WEB), earlier) is None


def test_names_without_an_address_are_never_guessed():
    b = second(**WEB, unresolved_addresses=("FQDN",))
    assert find("shadowed", b, first(src=WIDE, dst=WIDE)) is None
    assert find("shadowed", b, first(src=("any",), dst=("any",)))
    assert find("duplicate", b, first(**WEB, unresolved_addresses=("FQDN",)))


def test_rule_of_a_group_above_hides_a_rule_below():
    a = rule("SHARED", order="0", chain=("shared",), scope="Shared")
    b = rule("LOCAL", order="1", chain=("DG", "shared"), **WEB)
    assert "SHARED" in find("shadowed", b, a).reason
    assert find("shadowed", rule("NOWHERE", order="1", chain=("DG", "shared"), firewalls=(), **WEB), a) is None


# -- usage


def used(*counters, firewalls=None, **kw):
    return rule(counters=counters, firewalls=firewalls or tuple(c.firewall for c in counters), **kw)


def counter(name="FW1", count=0, last=None, since=400, read=0):
    return Counter(name, count, ago(last) if last is not None else None, ago(since) if since else None, ago(read))


def test_zero_hit_needs_proof():
    assert find("zero-hit", used(counter(last=100, count=5)))
    assert "Never used" in dict(find("zero-hit", used(counter())).evidence)["History"]
    assert find("zero-hit", used(counter(last=10, count=5))) is None
    assert isinstance(find("zero-hit", used(counter(since=12))), Undecided)  # reset or created 12 days ago
    assert isinstance(find("zero-hit", used(counter(), firewalls=("FW1", "FW2"))), Undecided)  # one is silent
    assert isinstance(find("zero-hit", used(counter(read=5))), Undecided)  # an old reading
    assert isinstance(find("zero-hit", rule()), Undecided)  # no counter at all
    assert find("zero-hit", used(counter(), counter("FW2", 9, last=3))) is None
    assert find("zero-hit", used(counter(), **OFF)) is None


def test_zero_hit_never_advises_removal_on_the_number_alone():
    c = CHECKS["zero-hit"]
    assert c.remediation.startswith("Do not remove the rule because of this number alone")
    evidence = dict(find("zero-hit", used(counter(), logs_traffic=False)).evidence)
    assert {"Telemetry", "Traffic log", "Counting since", "Dependencies"} <= set(evidence)
    assert evidence["Traffic log"].startswith("Off")


@pytest.mark.parametrize("days", [30, 60, 90, 180])
def test_windows(days):
    assert usage(used(counter(last=days, count=1)), NOW).unused_for(days, NOW)
    assert not usage(used(counter(last=days - 1, count=1)), NOW).unused_for(days, NOW)
    assert not usage(used(counter(since=days - 1)), NOW).unused_for(days, NOW)


def test_usage_states():
    assert usage(used(counter(last=2, count=9)), NOW).state == "used"
    assert usage(used(counter(last=200, count=9)), NOW).state == "previously_used"
    assert usage(used(counter()), NOW).state == "never_used"
    # The counter was reset, but the Hub saw hits before that.
    assert usage(used(counter(since=5), seen_in_use=True), NOW).state == "previously_used"
    assert usage(rule(), NOW).state == "no_counter"
    # No date from the firewall: only the time the Hub has known the rule counts.
    young = usage(used(counter(since=None), first_seen_at=ago(3)), NOW)
    assert young.idle_days(NOW) == 3
    two = usage(used(counter(last=50, count=1), counter("FW2", 1, last=40)), NOW)
    assert two.idle_days(NOW) == 40


# -- arithmetic


def test_range_helpers():
    a, b = merge([(1, 5), (10, 20)]), merge([(4, 12)])
    assert intersect(a, b) == [(4, 5), (10, 12)]
    assert contains(a, [(1, 3), (11, 20)]) and not contains(a, [(4, 11)]) and not contains(a, [(21, 22)])
    assert contains(ANY, a) and not contains(a, ANY) and contains(a, [])
    everything_but_private = complement(addresses("10.0.0.0/8"))
    assert open_to_internet(everything_but_private) and not open_to_internet(addresses("10.0.0.0/8"))
