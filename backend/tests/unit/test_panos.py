"""The connector against answers it may meet, without a database."""

import httpx
import panos_sim
import pytest
from fastapi.testclient import TestClient

from connectors.contracts import AuthenticationFailed, ConnectorError, UnexpectedAnswer, Unreachable
from connectors.panos.client import PanosClient, tls_context
from connectors.panos.connector import (
    SYSTEM_INFO,
    PanoramaConnector,
    StandaloneConnector,
    parse_disk,
    parse_management_cpu,
)


def answering(handler) -> PanosClient:
    return PanosClient("https://fw", "k3y", httpx.Client(transport=httpx.MockTransport(handler)), retry_wait=0)


def xml(body: str, status: int = 200):
    return lambda _: httpx.Response(status, text=body)


@pytest.fixture
def panorama(monkeypatch) -> PanoramaConnector:
    monkeypatch.setitem(panos_sim.STATE, "fault", "none")
    http = TestClient(panos_sim.app, base_url="http://sim")
    return PanoramaConnector(PanosClient("http://sim/panorama", panos_sim.KEY, http, retry_wait=0))


@pytest.mark.parametrize(
    "command",
    ["<request><restart><system/></restart></request>", "<set><x/></set>", "<commit></commit>", "<delete/>"],
)
def test_client_refuses_anything_but_show(command):
    def never(_):
        raise AssertionError("must not reach the network")

    with pytest.raises(ValueError):
        answering(never).show(command)


def test_key_travels_in_a_header_only():
    def handler(request):
        assert request.headers["x-pan-key"] == "k3y"
        assert "k3y" not in str(request.url) and b"k3y" not in request.content
        assert request.method == "POST"
        return httpx.Response(200, text="<response status='success'><result><ok/></result></response>")

    answering(handler).show(SYSTEM_INFO)


@pytest.mark.parametrize(
    ("body", "status", "error"),
    [
        ("<response status='error' code='16'><msg>no</msg></response>", 200, AuthenticationFailed),
        ("denied", 403, AuthenticationFailed),
        ("<html>login</html>", 200, UnexpectedAnswer),
        ("<response status='success'><result>", 200, UnexpectedAnswer),
        ("<response status='success'/>", 200, UnexpectedAnswer),
        ("not xml", 200, UnexpectedAnswer),
        ("Bad gateway", 502, Unreachable),
    ],
)
def test_bad_answers_become_clear_errors(body, status, error):
    with pytest.raises(error) as e:
        answering(xml(body, status)).show(SYSTEM_INFO)
    assert "k3y" not in str(e.value)


def test_entity_bombs_and_external_files_are_refused():
    for entity in ('<!ENTITY a "aaaa"><!ENTITY x "&a;&a;">', '<!ENTITY x SYSTEM "file:///etc/passwd">'):
        doc = f'<!DOCTYPE r [{entity}]><response status="success"><result>&x;</result></response>'
        with pytest.raises(UnexpectedAnswer):
            answering(xml(doc)).show(SYSTEM_INFO)


def test_a_short_interruption_is_retried():
    calls = []

    def handler(_):
        calls.append(1)
        if len(calls) < 3:
            raise httpx.ConnectError("reset")
        return httpx.Response(200, text="<response status='success'><result/></response>")

    answering(handler).show(SYSTEM_INFO)
    assert len(calls) == 3


def test_refused_key_is_not_retried():
    calls = []

    def handler(_):
        calls.append(1)
        return httpx.Response(403)

    with pytest.raises(AuthenticationFailed):
        answering(handler).show(SYSTEM_INFO)
    assert len(calls) == 1  # repeated attempts could lock the account


def test_certificates_are_always_checked():
    import ssl

    context = tls_context(None)
    assert context.verify_mode is ssl.CERT_REQUIRED and context.check_hostname


def test_inventory(panorama):
    found = panorama.inventory()
    by_name = {f.hostname: f for f in found.firewalls}
    assert len(by_name) == 14
    parents = {s.name: s.parent_external_id for s in found.scopes}
    assert parents["DC-Mumbai"] == "Datacenters" and parents["Datacenters"] == "Enterprise"
    assert "Decommissioned" in parents  # an empty device group still counts
    dc = by_name["MUM-DC1-FW01"]
    assert (dc.ha_state, dc.ha_peer_external_id) == ("active", "0079SIM00002")
    assert [m.vsys for m in dc.memberships] == ["vsys1", "vsys2"]
    assert dc.provider_attributes["app-version"] == "8935-9218"  # kept although no column exists for it
    assert by_name["MUM-DMZ-FW01"].memberships[0].policy_status == "out_of_sync"
    assert by_name["LAB-FW01"].memberships == ()
    assert not by_name["DEL-BR02-FW01"].connected


def test_health(panorama):
    reading = panorama.health("0079SIM00010")
    assert reading.dataplane_cpu > 90 and 0 < reading.management_cpu < 100
    assert reading.disk_used == 48  # the full log volume is ignored on purpose
    with pytest.raises(UnexpectedAnswer):
        panorama.health("0079SIM00008")


def test_wrong_kind_of_system_is_explained(panorama):
    with pytest.raises(ConnectorError, match="Palo Alto Panorama"):
        StandaloneConnector(panorama._client).check()
    http = TestClient(panos_sim.app, base_url="http://sim")
    with pytest.raises(ConnectorError, match="standalone"):
        PanoramaConnector(PanosClient("http://sim/standalone", panos_sim.KEY, http)).check()


def test_passive_panorama_is_refused(panorama, monkeypatch):
    monkeypatch.setitem(panos_sim.STATE, "fault", "passive")
    with pytest.raises(ConnectorError, match="passive"):
        panorama.inventory()


@pytest.mark.parametrize(
    ("line", "busy"),
    [
        ("%Cpu(s):  5.9 us,  2.0 sy,  0.0 ni, 91.6 id,  0.4 wa", 8.4),
        ("Cpu(s): 10.0%us,  2.0%sy,  0.0%ni, 88.0%id,  0.0%wa", 12.0),
        ("%Cpu(s):  0.0 us,  0.0 sy,  0.0 ni,100.0 id,  0.0 wa", 0.0),
        ("nothing useful", None),
    ],
)
def test_management_cpu_formats(line, busy):
    assert parse_management_cpu(line) == busy


def test_disk_without_known_mounts():
    assert parse_disk("Filesystem Size Used Avail Use% Mounted on\ntmpfs 1G 0 1G 99% /dev/shm") is None
