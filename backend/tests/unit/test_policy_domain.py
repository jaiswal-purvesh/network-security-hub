"""Address and port matching. A mistake here would hide a rule from a search, so the cases are explicit."""

import pytest

from app.modules.policies.domain import (
    EVERYTHING,
    Resolver,
    address_range,
    complement,
    merge,
    port_ranges,
    total_hits,
)
from connectors.contracts import NormalizedObject


def obj(scope, kind, name, value="", value_type="static", members=()):
    return NormalizedObject(scope, kind, name, value, value_type, tuple(members))


RESOLVER = Resolver(
    [
        obj("shared", "address", "NET", "10.0.0.0/8", "ip-netmask"),
        obj("shared", "address", "LOW", "192.0.2.1", "ip-netmask"),
        obj("child", "address", "NET", "10.9.0.0/16", "ip-netmask"),
        obj("child", "address", "SPAN", "10.1.1.5-10.1.1.9", "ip-range"),
        obj("shared", "address", "NAME", "www.example.com", "fqdn"),
        obj("shared", "address_group", "ALL", members=["NET", "LOW", "NAME"]),
        obj("shared", "address_group", "LOOP-A", members=["LOOP-B", "LOW"]),
        obj("shared", "address_group", "LOOP-B", members=["LOOP-A"]),
        obj("shared", "address_group", "DYN", "'web'", "dynamic"),
        obj("shared", "service", "WEB", "tcp/80,8000-8010", "port"),
        obj("shared", "service", "BOTH", "tcp/53, udp/53", "port"),
        obj("shared", "service_group", "SVC", members=["WEB", "service-https"]),
        obj("other", "address", "ELSEWHERE", "10.77.0.1", "ip-netmask"),
    ],
    {"shared": None, "child": "shared", "other": "shared"},
)


def matches(resolved, text):
    lo, hi = address_range(text)
    return any((a is None or a < hi) and (b is None or b > lo) for a, b in resolved.ranges)


def test_nearest_object_wins_even_inside_a_shared_group():
    assert matches(RESOLVER.addresses("shared", ["NET"]), "10.200.0.1")
    assert not matches(RESOLVER.addresses("child", ["NET"]), "10.200.0.1")
    assert not matches(RESOLVER.addresses("child", ["ALL"]), "10.200.0.1")
    assert matches(RESOLVER.addresses("child", ["ALL"]), "10.9.3.4")


def test_object_of_a_sibling_is_not_visible():
    assert RESOLVER.addresses("child", ["ELSEWHERE"]).unresolved == ("ELSEWHERE",)


def test_ranges_literals_and_families():
    span = RESOLVER.addresses("child", ["SPAN"])
    assert [matches(span, f"10.1.1.{n}") for n in (4, 5, 9, 10)] == [False, True, True, False]
    assert matches(RESOLVER.addresses("child", ["10.4.4.0/24"]), "10.4.0.0/16")
    six = RESOLVER.addresses("child", ["2001:db8::/32"])
    assert matches(six, "2001:db8::1") and not matches(six, "10.0.0.1")
    assert not matches(RESOLVER.addresses("child", ["0.0.0.0/0"]), "2001:db8::1")


def test_names_without_a_fixed_address_are_reported():
    assert RESOLVER.addresses("shared", ["ALL", "DYN"]).unresolved == ("DYN", "NAME")


def test_group_that_contains_itself():
    for name in ("LOOP-A", "LOOP-B"):
        found = RESOLVER.addresses("shared", [name])
        assert matches(found, "192.0.2.1") and found.unresolved == ()


def test_negation_means_everything_else():
    found = RESOLVER.addresses("child", ["NET"], negate=True)
    assert not matches(found, "10.9.1.1")
    assert matches(found, "10.8.1.1") and matches(found, "2001:db8::1")
    assert matches(found, "10.0.0.0/8")  # part of it lies outside
    assert RESOLVER.addresses("child", ["any"]).ranges == EVERYTHING


@pytest.mark.parametrize(
    ("ranges", "outside"),
    [([], [(None, None)]), ([(None, None)], []), ([(None, 5)], [(5, None)]), ([(5, None)], [(None, 5)]),
     ([(1, 3), (7, 9)], [(None, 1), (3, 7), (9, None)])],
)  # fmt: skip
def test_complement(ranges, outside):
    assert complement(ranges) == outside
    assert complement(outside) == ranges


def test_merge():
    assert merge([(5, 7), (1, 3), (3, 4), (6, None)]) == [(1, 4), (5, None)]
    assert merge([(None, 2), (1, 5)]) == [(None, 5)]


def test_services():
    found = RESOLVER.ports("child", ["SVC"]).ranges
    hit = lambda text: any(a < d and c < b for a, b in found for c, d in port_ranges(text))  # noqa: E731
    assert hit("443") and hit("tcp/8005") and hit("80") and not hit("udp/443") and not hit("8011")
    assert RESOLVER.ports("child", ["application-default"]).unresolved == ("application-default",)
    assert len(RESOLVER.ports("child", ["BOTH"]).ranges) == 2


@pytest.mark.parametrize("bad", ["", "tcp", "http", "70000", "9-1", "icmp/1", "1,,2", "-5", "tcp/"])
def test_bad_ports(bad):
    assert port_ranges(bad) is None


@pytest.mark.parametrize("bad", ["", "10.1.1", "10.0.0.9-10.0.0.1", "10.0.0.1-::1", "web", "10.0.0.0/33"])
def test_bad_addresses(bad):
    assert address_range(bad) is None


def test_a_pair_counts_once():
    pairs = {"A": "B", "B": "A"}
    readings = {"A": (100, "2026-01-02"), "B": (90, "2026-01-03"), "C": (5, None)}
    assert total_hits(readings, pairs) == (105, "2026-01-03")
    assert total_hits({"A": (0, None)}, {}) == (0, None)
