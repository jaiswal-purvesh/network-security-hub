"""Every check, and above all: what is not known must not pass."""

from dataclasses import replace
from datetime import UTC, date, datetime, timedelta

import pytest
from pydantic import ValidationError

from app.modules.network.path import Hop, Path
from app.modules.validation.domain import CHECKS, Facts, Policy, Standards, check, overall

NOW = datetime(2027, 1, 1, 12, tzinfo=UTC)
PLACE = {"network": "site", "subnet": "app", "cidr": "10.1.1.0/24", "cloud": "on_premises", "environment": "production",
         "application": "", "system": "", "filter": "", "zone": ""}  # fmt: skip
INTERNET = PLACE | {"cloud": "internet", "environment": "", "cidr": "", "subnet": ""}
DB = PLACE | {"subnet": "db", "cidr": "10.1.2.0/24"}
FW = {"id": "1", "name": "FW1", "entry": "e1", "entry_zone": "app", "exit": "e2", "exit_zone": "db", "nat": [], "route": "r",
      "entry_guessed": False}  # fmt: skip
WAY = Path("10.1.1.5", "10.1.2.5", "complete", hops=[Hop("firewall", "FW1", "", "FW1", NOW)], gateways=[FW],
           source_filter=("none", ""), destination_filter=("none", ""), source_place=PLACE, destination_place=DB,
           symmetric=True)  # fmt: skip
FULL = Standards(
    environments=[{"source": "production", "destination": "production", "decision": "allowed"}], other_ports="allowed",
    ports=[{"service": "tcp/23", "name": "Telnet", "decision": "blocked"}, {"service": "TCP/22", "decision": "review"}],
    ssl_bypass="blocked", ssl_bypass_names=["*.bank.example"], inspection_internet="required",
    inspection_internal="required", permanent_access="blocked", max_days=365, justification_length=10,
)  # fmt: skip
GOOD = Facts(
    complete=True, trouble=(), services=("tcp/443",), fqdns=(), resolved={}, paths=[WAY], environment="production",
    ssl_bypass=False, justification="Payments needs its database", start_on=None, end_on=date(2027, 6, 1),
    policies=[Policy("FW1", "none")], now=NOW,
)  # fmt: skip


def status(facts=GOOD, standards=FULL):
    return {r.code: r.status for r in check(facts, standards)}


def test_a_good_rule_passes():
    found = check(GOOD, FULL)
    assert {r.code for r in found} == set(CHECKS)
    assert overall(found) == "pass", found
    assert all(r.observed for r in found)


def test_without_standards_nothing_that_needs_one_passes():
    found = status(standards=Standards())
    for code in ("environments", "ports", "duration", "justification"):
        assert found[code] == "unverified", code
    assert status(replace(GOOD, paths=[replace(WAY, gateways=[])]), Standards())["inspection"] == "unverified"
    assert status(replace(GOOD, ssl_bypass=True), Standards())["ssl_bypass"] == "unverified"
    assert overall(check(GOOD, Standards())) == "unverified"


@pytest.mark.parametrize("state", ["unknown", "none"])
def test_without_a_path_neither_the_path_nor_the_inspection_passes(state):
    found = status(replace(GOOD, paths=[WAY, replace(WAY, status=state, reason="No route.", gateways=[])]))
    assert found["path"] == ("unverified" if state == "unknown" else "fail")
    assert found["inspection"] == found["return"] == found["nat"] == "unverified"
    assert status(replace(GOOD, paths=[]))["path"] == "unverified"


def test_an_entry_with_mistakes():
    found = check(replace(GOOD, complete=False, trouble=("Port is missing",), paths=[]), FULL)
    assert overall(found) == "fail"
    assert {r.status for r in found if r.code not in ("entry", "justification", "duration")} == {"unverified"}


@pytest.mark.parametrize(
    ("facts", "code", "expected"),
    [
        ({"paths": [replace(WAY, source_place={})]}, "source", "unverified"),
        ({"paths": [replace(WAY, destination_place={})]}, "destination", "unverified"),
        ({"paths": [replace(WAY, source_place=PLACE | {"environment": ""})]}, "environments", "unverified"),
        ({"paths": [replace(WAY, source_place=PLACE | {"environment": "uat"})]}, "environments", "unverified"),
        ({"environment": "uat"}, "environments", "warning"),
        ({"fqdns": ("a.example",)}, "names", "unverified"),
        ({"fqdns": ("a.example",), "resolved": {"a.example": "The name does not exist."}}, "names", "unverified"),
        ({"fqdns": ("a.example",), "resolved": {"a.example": ["192.0.2.1"]}}, "names", "pass"),
        ({"services": ("tcp/20-25",)}, "ports", "fail"),
        ({"services": ("any",)}, "ports", "fail"),
        ({"services": ("tcp/22",)}, "ports", "warning"),
        ({"breadth": [("fail", "Wide", "All of it.", "Less.")]}, "breadth", "fail"),
        ({"breadth": [("warning", "Wide", "Much.", "Less.")]}, "breadth", "warning"),
        ({"paths": [replace(WAY, gateways=[])]}, "inspection", "fail"),
        ({"paths": [WAY, replace(WAY, gateways=[])]}, "inspection", "fail"),
        ({"paths": [replace(WAY, gateways=[], destination_place=PLACE)]}, "inspection", "not_applicable"),
        ({"paths": [replace(WAY, symmetric=False, return_reason="Other way.")]}, "return", "warning"),
        ({"paths": [replace(WAY, symmetric=None)]}, "return", "unverified"),
        ({"paths": [replace(WAY, destination_place=INTERNET)]}, "nat", "warning"),
        ({"paths": [replace(WAY, gateways=[FW | {"nat": ["hide"]}])]}, "nat", "pass"),
        ({"paths": [replace(WAY, source_filter=("blocked", "nsg"))]}, "source_filter", "warning"),
        ({"paths": [replace(WAY, destination_filter=("unknown", "nsg"))]}, "destination_filter", "unverified"),
        ({"paths": [replace(WAY, destination_filter=("allowed", "nsg"))]}, "destination_filter", "pass"),
        ({"policies": [Policy("FW1", "allowed", "r", "g")]}, "policy", "warning"),
        ({"policies": [Policy("FW1", "blocked", "r", "g")]}, "policy", "warning"),
        ({"duplicates": ("Same traffic as rule 2",)}, "duplicates", "warning"),
        ({"ssl_bypass": True}, "ssl_bypass", "fail"),
        ({"ssl_bypass": True, "fqdns": ("pay.bank.example",)}, "ssl_bypass", "pass"),
        ({"ssl_bypass": True, "fqdns": ("pay.bank.example", "x.example")}, "ssl_bypass", "fail"),
        ({"ssl_bypass": None}, "ssl_bypass", "not_applicable"),
        ({"justification": " "}, "justification", "fail"),
        ({"justification": "needed"}, "justification", "fail"),
        ({"end_on": None}, "duration", "fail"),
        ({"end_on": date(2026, 12, 31)}, "duration", "fail"),
        ({"end_on": date(2029, 1, 1)}, "duration", "fail"),
        ({"start_on": date(2027, 7, 1)}, "duration", "fail"),
    ],
)
def test_each_check(facts, code, expected):
    assert status(replace(GOOD, **facts))[code] == expected


def test_old_network_data_proves_nothing():
    later = replace(GOOD, now=NOW + timedelta(hours=FULL.max_age_hours + 1))
    assert status(later)["path"] == "unverified"


def test_a_mandatory_gap_weighs_more_than_a_warning_and_less_than_a_failure():
    gap = replace(GOOD, fqdns=("a.example",), duplicates=("Same",))
    assert overall(check(gap, FULL)) == "unverified"
    assert overall(check(replace(gap, justification=""), FULL)) == "fail"
    assert overall(check(replace(GOOD, paths=[replace(WAY, symmetric=None)]), FULL)) == "warning"


@pytest.mark.parametrize(
    "content",
    [
        {"ports": [{"service": "443", "decision": "blocked"}]},
        {"ports": [{"service": "tcp/70000", "decision": "blocked"}]},
        {"ports": [{"service": "tcp/23", "decision": "blocked"}, {"service": "TCP/23", "decision": "review"}]},
        {"environments": [{"source": "moon", "destination": "uat", "decision": "allowed"}]},
        {"environments": [{"source": "uat", "destination": "uat", "decision": d} for d in ("allowed", "blocked")]},
        {"max_days": 0},
        {"surprise": True},
    ],
)
def test_standards_that_make_no_sense(content):
    with pytest.raises(ValidationError):
        Standards(**content)
