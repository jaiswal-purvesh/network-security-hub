"""Interfaces and routes, as the two routing engines of PAN-OS describe them."""

import json

import httpx
import pytest

from connectors.contracts import AuthenticationFailed, NormalizedRoute, UnexpectedAnswer
from connectors.panos import network
from connectors.panos.client import PanosClient

INTERFACES = """<ifnet>
<entry><name>ethernet1/1</name><zone>outside</zone><fwd>vr:default</fwd><vsys>1</vsys><ip>203.0.113.1/24</ip>
  <addr><member>203.0.113.2/24</member></addr><addr6><member>fe80::1/64</member></addr6></entry>
<entry><name>ethernet1/2</name><zone>in</zone><fwd>lr:main</fwd><vsys>2</vsys><ip>10.0.0.1/24</ip></entry>
<entry><name>ethernet1/3</name><zone>lan</zone><fwd>N/A</fwd><vsys>1</vsys><ip>10.9.0.1/24</ip></entry>
<entry><name>ethernet1/4</name><zone>lan</zone><fwd>vr:default</fwd><vsys>1</vsys><ip>N/A</ip></entry></ifnet>"""
LEGACY = """
<entry><virtual-router>default</virtual-router><destination>0.0.0.0/0</destination><nexthop>203.0.113.254</nexthop>
  <flags>A S</flags><interface>ethernet1/1</interface></entry>
<entry><virtual-router>default</virtual-router><destination>10.0.0.0/24</destination><nexthop>10.0.0.1</nexthop>
  <flags>A C</flags><interface>ethernet1/2</interface></entry>
<entry><virtual-router>default</virtual-router><destination>10.0.0.1/32</destination><nexthop>0.0.0.0</nexthop>
  <flags>A H</flags><interface/></entry>
<entry><virtual-router>default</virtual-router><destination>10.7.0.0/16</destination><nexthop>10.0.0.9</nexthop>
  <flags>S</flags><interface>ethernet1/2</interface></entry>"""
ADVANCED = {
    "main": {
        "0.0.0.0/0": [{"protocol": "static", "selected": True, "nexthops": [
            {"ip": "203.0.113.254", "interfaceName": "ethernet1/1", "active": True}]}],
        "10.0.0.0/24": [{"protocol": "connected", "selected": True, "nexthops": [
            {"directlyConnected": True, "interfaceName": "ethernet1/2", "active": True}]}],
        "10.7.0.0/16": [{"protocol": "static", "nexthops": [{"ip": "10.0.0.9", "interfaceName": "ethernet1/2"}]}],
    }
}  # fmt: skip


def _read(routes=None, advanced=None):
    def handler(request):
        asked = request.content.decode()
        body = advanced if "advanced-routing" in asked else routes if "routing" in asked else INTERFACES
        if body is None:
            return httpx.Response(200, text="<response status='error' code='17'><msg>no</msg></response>")
        if body == "denied":
            return httpx.Response(403)
        return httpx.Response(200, text=f"<response status='success'><result>{body}</result></response>")

    client = PanosClient("https://fw", "k", httpx.Client(transport=httpx.MockTransport(handler)), retry_wait=0)
    return network.read(client, None)


def test_the_legacy_engine():
    found = _read(LEGACY)
    assert [(i.name, i.zone, i.address, i.router, i.vsys) for i in found.interfaces] == [
        ("ethernet1/1", "outside", "203.0.113.1/24", "default", "vsys1"),
        ("ethernet1/1", "outside", "203.0.113.2/24", "default", "vsys1"),
        ("ethernet1/2", "in", "10.0.0.1/24", "main", "vsys2"),
    ]
    # Only routes that are in use, and no next hop for a network that is connected.
    assert found.routes == (
        NormalizedRoute("0.0.0.0/0", "203.0.113.254", "ethernet1/1", "default"),
        NormalizedRoute("10.0.0.0/24", "", "ethernet1/2", "default"),
    )


@pytest.mark.parametrize("legacy", [None, ""])
def test_the_advanced_engine(legacy):
    found = _read(legacy, f"<json>{json.dumps(ADVANCED)}</json>")
    assert found.routes == (
        NormalizedRoute("0.0.0.0/0", "203.0.113.254", "ethernet1/1", "main"),
        NormalizedRoute("10.0.0.0/24", "", "ethernet1/2", "main"),
    )


def test_no_routes_are_an_error_and_not_an_empty_table():
    for advanced in (None, "", "<json>[]</json>", "<json>{broken</json>"):
        with pytest.raises(UnexpectedAnswer):
            _read("", advanced)
    with pytest.raises(AuthenticationFailed):
        _read("denied")
