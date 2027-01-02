"""The route engine. What it does not know must never look like a path."""

from datetime import UTC, datetime

import pytest

from app.modules.network.path import (
    FilterRule,
    FirewallRoute,
    Gateway,
    Interface,
    Nat,
    NetworkMap,
    Route,
    Segment,
    Subnet,
    rng,
    trace,
)

NOW = datetime(2027, 1, 1, tzinfo=UTC)
WEB = ["tcp/443"]


def gateway(**changes):
    return Gateway(**({
        "id": "g1", "name": "FW1", "names": ("FW1", "S1", ),
        "interfaces": (Interface("eth1", "outside", "203.0.113.1/24"), Interface("eth2", "app", "10.1.1.1/24"),
                       Interface("eth3", "db", "10.1.2.1/24")),
        "routes": (FirewallRoute("0.0.0.0/0", "203.0.113.254", "eth1"), FirewallRoute("10.1.1.0/24", "", "eth2"),
                   FirewallRoute("10.1.2.0/24", "", "eth3")),
        "read_at": NOW,
    } | changes))  # fmt: skip


def site(**changes):
    return Segment(**({
        "id": "s1", "name": "site", "environment": "production",
        "subnets": (Subnet("app", "10.1.1.0/24", "main"), Subnet("db", "10.1.2.0/24", "main")),
        "routes": (Route("main", "0.0.0.0/0", "firewall", "FW1"),), "read_at": NOW,
    } | changes))  # fmt: skip


def vnet(**changes):
    return Segment(**({
        "id": "v1", "name": "vnet", "cloud": "azure",
        "subnets": (Subnet("a", "10.5.1.0/24", "rt", "nsg-a"), Subnet("b", "10.5.2.0/24", "rt", "nsg-b")),
        "routes": (Route("rt", "0.0.0.0/0", "internet"),),
        "filters": (
            FilterRule("nsg-a", "out", "allow", ("Any",), ("Any",), ("any",), "out", 100),
            FilterRule("nsg-b", "in", "allow", ("10.5.1.0/24",), ("Any",), ("tcp/1433",), "sql", 100),
            FilterRule("nsg-b", "in", "deny", ("Any",), ("Any",), ("any",), "deny", 4096),
        ), "read_at": NOW,
    } | changes))  # fmt: skip


def one(m, source, destination, services=WEB):
    found = trace(m, source, destination, services)
    assert len(found) == 1
    return found[0]


def test_two_subnets_of_a_site_meet_at_the_firewall():
    p = one(NetworkMap((site(),), (gateway(),)), "10.1.1.5", "10.1.2.5")
    assert (p.status, p.symmetric) == ("complete", True)
    assert [(g["name"], g["entry_zone"], g["exit_zone"]) for g in p.gateways] == [("FW1", "app", "db")]
    assert p.source_place["environment"] == "production"


def test_the_internet_is_reached_and_answers_come_back():
    p = one(NetworkMap((site(),), (gateway(),)), "10.1.1.5", "198.51.100.7")
    assert (p.status, p.symmetric) == ("complete", True)
    assert p.gateways[-1]["exit_zone"] == "outside"
    assert p.destination_place["cloud"] == "internet"


@pytest.mark.parametrize(
    ("segments", "gateways"),
    [
        ((site(),), ()),  # the firewall is not connected
        ((site(),), (gateway(routes=(), interfaces=(), read_at=None, unread="Not read."),)),
        ((site(routes=()),), (gateway(),)),  # no route table
        ((site(routes=(Route("main", "10.9.0.0/16", "firewall", "FW1"),)),), (gateway(),)),  # no matching route
        ((site(routes=(Route("main", "0.0.0.0/0", "network", "elsewhere"),)),), (gateway(),)),
        ((site(subnets=(Subnet("app", "10.1.1.0/24", "main"),)),), (gateway(interfaces=(), routes=()),)),
    ],
)
def test_missing_information_never_gives_a_path(segments, gateways):
    found = trace(NetworkMap(segments, gateways), "10.1.1.5", "10.1.2.5", WEB)
    assert found and all(p.status != "complete" and p.reason for p in found)


def test_an_unknown_source_stays_unknown():
    p = one(NetworkMap((site(),), ()), "172.16.0.9", "10.1.2.5")
    assert p.status == "unknown" and p.source_place == {} and p.destination_place["subnet"] == "db"


def test_a_route_to_nowhere_and_a_loop_are_no_path():
    m = NetworkMap((site(routes=(Route("main", "0.0.0.0/0", "none"),)),), (gateway(),))
    assert one(m, "10.1.1.5", "10.1.2.5").status == "none"
    a = site(routes=(Route("main", "0.0.0.0/0", "network", "other"),), subnets=(Subnet("app", "10.1.1.0/24", "main"),))
    b = Segment("s2", "other", subnets=(), routes=(Route("main", "0.0.0.0/0", "network", "site#main"),))
    far = Segment("s3", "far", subnets=(Subnet("x", "10.8.0.0/24", "main"),), routes=())
    assert one(NetworkMap((a, b, far), ()), "10.1.1.5", "10.8.0.5").status == "none"


def test_the_longest_prefix_decides():
    other = gateway(id="g2", name="FW2", names=("FW2",))
    m = NetworkMap(
        (
            site(
                routes=(Route("main", "0.0.0.0/0", "firewall", "FW1"), Route("main", "10.1.2.0/24", "firewall", "FW2"))
            ),
        ),
        (gateway(), other),
    )
    p = one(m, "10.1.1.5", "10.1.2.5")
    assert p.gateways[0]["name"] == "FW2"
    assert p.symmetric is False and p.return_reason  # the answer takes FW1


def test_two_equal_routes_leave_the_way_open():
    both = (Route("main", "0.0.0.0/0", "firewall", "FW1"), Route("main", "0.0.0.0/0", "firewall", "FW2"))
    m = NetworkMap((site(routes=both),), (gateway(), gateway(id="g2", name="FW2", names=("FW2",))))
    assert one(m, "10.1.1.5", "10.1.2.5").status == "unknown"


def test_a_route_for_only_a_part_of_the_destination():
    routes = (Route("main", "0.0.0.0/0", "firewall", "FW1"), Route("main", "10.1.2.128/25", "internet"))
    m = NetworkMap((site(routes=routes),), (gateway(),))
    assert one(m, "10.1.1.5", "10.1.2.0/24").status == "unknown"
    assert one(m, "10.1.1.5", "10.1.2.5").status == "complete"


def test_cloud_subnets_reach_each_other_without_a_firewall():
    p = one(NetworkMap((vnet(),), ()), "10.5.1.5", "10.5.2.5", ["tcp/1433"])
    assert p.status == "complete" and p.gateways == []
    assert (p.source_filter[0], p.destination_filter[0]) == ("allowed", "allowed")
    assert one(NetworkMap((vnet(),), ()), "10.5.1.5", "10.5.2.5").destination_filter[0] == "blocked"
    assert (
        one(NetworkMap((vnet(),), ()), "10.5.1.5", "10.5.2.5", ["tcp/1433", "tcp/22"]).destination_filter[0]
        == "blocked"
    )


def test_nat_changes_the_destination_only_in_its_zones():
    nat = Nat("publish", [(None, None)], [rng("203.0.113.50")], [(None, None)], frozenset({"outside"}),
              frozenset({"outside"}), translated_destination="10.1.2.5", destination_range=rng("10.1.2.5"))  # fmt: skip
    m = NetworkMap((site(),), (gateway(nat=(nat,)),))
    p = one(m, "198.51.100.7", "203.0.113.50")
    assert p.status == "complete" and p.gateways[0]["exit_zone"] == "db" and "publish" in p.gateways[0]["nat"][0]
    unclear = Nat("publish", [(None, None)], [(None, None)], [(None, None)], unclear=True, translated_destination="x")
    assert one(NetworkMap((site(),), (gateway(nat=(unclear,)),)), "198.51.100.7", "203.0.113.50").status != "complete"


def test_a_private_address_is_not_on_the_internet():
    p = one(NetworkMap((site(),), (gateway(),)), "10.1.1.5", "10.77.0.9")
    assert p.status != "complete"
