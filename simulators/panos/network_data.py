"""Interfaces and routes of the simulated firewalls. They fit the simulated tickets and the example network file."""

# serial -> (interfaces, routes). Interface: name, zone, address. Route: prefix, next hop, interface.
_MUMBAI = (
    [
        ("ae1.20", "infra", "10.10.20.1/24"), ("ae1.30", "infra", "10.10.30.1/24"), ("ae1.40", "pay-app", "10.10.40.1/24"),
        ("ae1.41", "pay-db", "10.10.41.1/24"), ("ae1.70", "infra", "10.10.70.1/24"), ("ae1.80", "infra", "10.10.80.1/24"),
        ("ae1.90", "erp", "10.10.90.1/24"), ("ae1.50", "users", "10.50.0.1/16"), ("ethernet1/10", "transit", "10.10.254.1/29"),
        ("tunnel.20", "wan", "10.255.1.1/30"), ("tunnel.81", "cloud", "10.255.2.1/30"), ("tunnel.82", "cloud", "10.255.2.5/30"),
        ("ethernet1/12", "branches", "10.255.6.1/30"), ("tunnel.90", "cloud", "10.255.3.1/30"), ("tunnel.31", "wan", "10.255.4.1/30"), ("tunnel.33", "wan", "10.255.4.5/30"),
    ],
    [
        ("0.0.0.0/0", "10.10.254.2", "ethernet1/10"), ("10.10.60.0/24", "10.10.254.2", "ethernet1/10"),
        ("10.20.0.0/16", "10.255.1.2", "tunnel.20"), ("10.100.0.0/20", "10.255.2.2", "tunnel.81"),
        ("10.120.0.0/16", "10.255.3.2", "tunnel.90"), ("10.167.0.0/16", "10.255.3.2", "tunnel.90"),
        ("10.60.0.0/16", "10.255.6.2", "ethernet1/12"),
        ("10.31.0.0/16", "10.255.4.2", "tunnel.31"), ("10.33.0.0/16", "10.255.4.6", "tunnel.33"),
    ],
)  # fmt: skip
_PUNE = (
    [
        ("ae1.40", "pay-app", "10.20.40.1/24"), ("ae1.41", "pay-db", "10.20.41.1/24"), ("ae1.80", "infra", "10.20.80.1/24"),
        ("ae1.20", "infra", "10.20.20.1/24"), ("tunnel.10", "wan", "10.255.1.2/30"),
    ],
    [("0.0.0.0/0", "10.255.1.1", "tunnel.10")],
)  # fmt: skip
_DMZ = (
    [("ethernet1/1", "untrust", "203.0.113.2/27"), ("ethernet1/2", "dmz", "10.10.60.1/24"), ("ethernet1/3", "trust", "10.10.254.2/29")],
    [("0.0.0.0/0", "203.0.113.1", "ethernet1/1"), ("10.0.0.0/8", "10.10.254.1", "ethernet1/3")],
)  # fmt: skip
NETWORKS: dict[str, tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]] = {
    "0079SIM00001": _MUMBAI,
    "0079SIM00002": _MUMBAI,
    "0079SIM00003": _PUNE,
    "0079SIM00004": _PUNE,
    "0079SIM00005": _DMZ,
    "0079SIM00006": _DMZ,
    "0079SIM00007": (
        [("ethernet1/1", "untrust", "192.0.2.10/29"), ("ethernet1/2", "trust", "10.31.10.1/24"), ("tunnel.1", "dc", "10.255.4.2/30")],
        [("0.0.0.0/0", "192.0.2.9", "ethernet1/1"), ("10.0.0.0/8", "10.255.4.1", "tunnel.1")],
    ),
    "0079SIM00009": (
        [("ethernet1/1", "untrust", "192.0.2.18/29"), ("ethernet1/2", "trust", "10.33.10.1/24"), ("tunnel.1", "dc", "10.255.4.6/30")],
        [("0.0.0.0/0", "192.0.2.17", "ethernet1/1"), ("10.0.0.0/8", "10.255.4.5", "tunnel.1")],
    ),
    # Two Azure firewalls that work side by side. The example file sends one subnet to the second of them.
    "0079SIM00011": (
        [("ethernet1/1", "data", "10.100.0.4/24"), ("tunnel.1", "app", "10.255.2.2/30")],
        [("0.0.0.0/0", "10.255.2.1", "tunnel.1"), ("10.100.8.0/22", "10.100.0.1", "ethernet1/1")],
    ),
    "0079SIM00012": (
        [("ethernet1/1", "data", "10.100.0.5/24"), ("tunnel.1", "app", "10.255.2.6/30")],
        [("0.0.0.0/0", "10.255.2.5", "tunnel.1"), ("10.100.8.0/22", "10.100.0.1", "ethernet1/1")],
    ),
    "0079SIM00013": (
        [("ethernet1/1", "app", "10.120.15.4/28"), ("ethernet1/2", "untrust", "192.0.2.34/29"), ("tunnel.1", "dc", "10.255.3.2/30")],
        [
            ("0.0.0.0/0", "192.0.2.33", "ethernet1/2"), ("10.0.0.0/8", "10.255.3.1", "tunnel.1"),
            ("10.120.0.0/20", "10.120.15.1", "ethernet1/1"), ("10.167.0.0/16", "10.120.15.1", "ethernet1/1"),
        ],
    ),
    "0079SIM00099": (
        [("ethernet1/1", "untrust", "192.0.2.42/29"), ("ethernet1/2", "trust", "10.44.0.1/20"), ("ethernet1/3", "ot", "10.44.8.1/24"),
         ("tunnel.1", "vpn", "10.255.5.2/30")],
        [("0.0.0.0/0", "192.0.2.41", "ethernet1/1"), ("10.0.0.0/8", "10.255.5.1", "tunnel.1")],
    ),
}  # fmt: skip
CHANGED: dict[str, tuple] = {}


def _of(serial: str) -> tuple[list, list]:
    return CHANGED.get(serial) or NETWORKS.get(serial, ([], []))


def interfaces_xml(serial: str) -> str:
    entries = "".join(
        f"<entry><name>{name}</name><zone>{zone}</zone><fwd>vr:default</fwd><vsys>1</vsys><dyn-addr/><addr6/>"
        f"<tag>0</tag><ip>{address}</ip><id>{i}</id><addr/></entry>"
        for i, (name, zone, address) in enumerate(_of(serial)[0], start=16)
    )
    spare = "<entry><name>ethernet1/20</name><zone/><fwd>N/A</fwd><vsys>0</vsys><ip>N/A</ip><id>99</id></entry>"
    return f"<ifnet>{entries}{spare}</ifnet><hw></hw>"


def routes_xml(serial: str) -> str:
    def entry(destination: str, hop: str, interface: str, flags: str) -> str:
        return (
            f"<entry><virtual-router>default</virtual-router><destination>{destination}</destination><nexthop>{hop}</nexthop>"
            f"<metric>10</metric><flags>{flags}</flags><age/><interface>{interface}</interface>"
            f"<route-table>unicast</route-table></entry>"
        )

    interfaces, routes = _of(serial)
    found = [entry(p, h, i, "A S") for p, h, i in routes]
    for name, _, address in interfaces:
        host = address.split("/")[0]
        found += [entry(f"{host}/32", "0.0.0.0", "", "A H")]
    # A route that lost against a better one. It must not be used.
    found += [entry("10.99.0.0/16", "192.0.2.250", "ethernet1/1", "S")] if routes else []
    return f"<flags>flags: A:active, C:connect, H:host, S:static</flags>{''.join(found)}"
