"""Interfaces and active routes of a PAN-OS firewall.

The legacy routing engine answers in XML. With advanced routing the same question goes to another command, whose
answer is JSON inside the XML. Both follow the documentation and have not been checked against a live system.
"""

import json
from ipaddress import ip_interface, ip_network
from typing import Any
from xml.etree.ElementTree import Element

from connectors.contracts import (
    AuthenticationFailed,
    NetworkReading,
    NormalizedInterface,
    NormalizedRoute,
    UnexpectedAnswer,
)
from connectors.panos.client import PanosClient

INTERFACES = "<show><interface>all</interface></show>"
ROUTES = "<show><routing><route></route></routing></show>"
ADVANCED_ROUTES = "<show><advanced-routing><route></route></advanced-routing></show>"
MAX_ROUTES = 20_000


def read(client: PanosClient, target: str | None) -> NetworkReading:
    interfaces = tuple(_interfaces(client.show(INTERFACES, target=target)))
    try:
        routes = list(_routes(client.show(ROUTES, target=target)))
    except AuthenticationFailed:
        raise
    except UnexpectedAnswer:
        routes = []
    if not routes:
        try:
            routes = list(_advanced(client.show(ADVANCED_ROUTES, target=target)))
        except AuthenticationFailed:
            raise
        except UnexpectedAnswer:
            routes = []
    if not routes:
        raise UnexpectedAnswer("The firewall gave no routes.")
    if len(routes) > MAX_ROUTES:
        raise UnexpectedAnswer(f"The firewall has more than {MAX_ROUTES:,} routes.")
    return NetworkReading(interfaces, tuple(dict.fromkeys(routes)))


def _interfaces(result: Element) -> Any:
    for entry in result.iterfind("ifnet/entry"):
        name = (entry.findtext("name") or "").strip()
        router = (entry.findtext("fwd") or "").strip()
        # A logical router of the advanced engine is written lr:name.
        router = router.partition(":")[2] if router.startswith(("vr:", "lr:")) else ""
        addresses = [entry.findtext("ip") or ""]
        addresses += [m.text or "" for part in ("addr", "addr6") for m in entry.iterfind(f"{part}/member")]
        for text in dict.fromkeys(a.strip() for a in addresses):
            try:
                address = ip_interface(text)
            except ValueError:
                continue  # N/A, or an address that DHCP has not given yet
            if "/" in text and name and router and not address.is_link_local:
                vsys = (entry.findtext("vsys") or "1").strip()
                yield NormalizedInterface(
                    name,
                    (entry.findtext("zone") or "").strip(),
                    text,
                    router,
                    f"vsys{vsys}" if vsys.isdigit() else vsys,
                )


def _hop(text: str | None) -> str:
    value = (text or "").strip()
    return "" if value in ("", "0.0.0.0", "::") else value  # noqa: S104


def _routes(result: Element) -> Any:
    for entry in result.iterfind("entry"):
        flags = (entry.findtext("flags") or "").split()
        if "A" not in flags or "H" in flags:
            continue  # not in use, or only the address of the firewall itself
        prefix = (entry.findtext("destination") or "").strip()
        if _valid(prefix):
            hop = _hop(entry.findtext("nexthop"))
            # Connected routes name the interface's own address as the next hop.
            yield NormalizedRoute(
                prefix, "" if "C" in flags else hop, (entry.findtext("interface") or "").strip(),
                (entry.findtext("virtual-router") or "default").strip(),
            )  # fmt: skip


def _advanced(result: Element) -> Any:
    text = result.findtext("json") or result.text or ""
    try:
        routers = json.loads(text)
    except ValueError as exc:
        raise UnexpectedAnswer("The routes are not readable.") from exc
    if not isinstance(routers, dict):
        raise UnexpectedAnswer("The routes are not readable.")
    for router, prefixes in routers.items():
        for prefix, entries in prefixes.items() if isinstance(prefixes, dict) else ():
            for entry in entries if isinstance(entries, list) else ():
                if not isinstance(entry, dict) or not (entry.get("selected") or entry.get("installed")):
                    continue
                for hop in entry.get("nexthops") or ():
                    if _valid(prefix) and isinstance(hop, dict) and hop.get("active", True):
                        direct = entry.get("protocol") == "connected" or hop.get("directlyConnected")
                        to = "" if direct else _hop(hop.get("ip"))
                        yield NormalizedRoute(prefix, to, str(hop.get("interfaceName") or ""), str(router))


def _valid(prefix: str) -> bool:
    try:
        ip_network(prefix)
    except ValueError:
        return False
    return True
