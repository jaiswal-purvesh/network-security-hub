import panos_sim
import pytest
from sqlalchemy import select, text

from app.core.config import get_settings
from app.core.db import get_sessionmaker
from app.modules.firewalls import application as firewalls
from app.modules.integrations import application as integrations
from app.modules.integrations.infrastructure import Integration
from app.modules.jobs import application as jobs

LIVE = {
    "name": "Real Panorama",
    "type": "panorama",
    "base_url": "https://panorama.example.com",
    "credential": {"vault_name": "kv-hub", "secret_name": "panorama-read"},
}


@pytest.fixture
def sim(simulator):
    with get_sessionmaker()() as db:
        integrations.seed_simulated(db, get_settings().simulator_url)
        db.commit()
        ids = dict(db.execute(select(Integration.type, Integration.id)).all())
    return ids


@pytest.fixture
def run(queued):
    def _run(client, integration_id, what="sync"):
        r = client.post(f"/api/v1/integrations/{integration_id}/{what}")
        assert r.status_code == 202, r.text
        with get_sessionmaker()() as db:
            jobs.run(db, queued.pop())
        return client.get(f"/api/v1/jobs/{r.json()['id']}").json()

    return _run


def test_sync_fills_the_inventory(as_user, sim, run):
    c = as_user("firewall-engineer")
    job = run(c, sim["panorama"])
    assert job["status"] == "succeeded", job
    assert job["result"] == {
        "firewalls": 14, "device_groups": 10, "added": 14, "changed": 0, "removed": 0, "health_failed": 0,
    }  # fmt: skip
    rows = c.get("/api/v1/firewalls").json()["items"]
    assert [r["hostname"] for r in rows] == sorted(r["hostname"] for r in rows)
    assert {r["data_origin"] for r in rows} == {"simulated"}
    by = {r["hostname"]: r for r in rows}
    assert by["CHN-BR04-FW01"]["health"] == "critical"
    assert by["DEL-BR02-FW01"]["health_reasons"] == ["Not connected"]
    assert by["AWS-EDGE-VMFW01"]["support"] == "ended"
    detail = c.get(f"/api/v1/firewalls/{by['MUM-DC1-FW01']['id']}").json()
    assert detail["ha_peer"]["hostname"] == "MUM-DC1-FW02"
    assert detail["provider_attributes"]["multi-vsys"] == "yes"
    samples = c.get(f"/api/v1/firewalls/{detail['id']}/health").json()
    assert len(samples) == 1 and samples[0]["sessions_max"] == 25_000_000
    status = c.get(f"/api/v1/integrations/{sim['panorama']}").json()
    assert status["status"] == "connected" and "SIM-PANORAMA-01" in status["status_detail"]
    assert status["verification"] == "unverified"


def test_second_sync_changes_nothing(as_user, sim, run):
    c = as_user("firewall-engineer")
    run(c, sim["panorama"])
    before = {f["serial"]: f["id"] for f in c.get("/api/v1/firewalls").json()["items"]}
    job = run(c, sim["panorama"])
    assert (job["result"]["added"], job["result"]["changed"], job["result"]["removed"]) == (0, 0, 0)
    assert {f["serial"]: f["id"] for f in c.get("/api/v1/firewalls").json()["items"]} == before


def test_disappeared_firewall_is_kept_as_removed_and_can_return(as_user, sim, run, simulator):
    c = as_user("firewall-engineer")
    run(c, sim["panorama"])
    simulator["fault"] = "shrink"
    assert run(c, sim["panorama"])["result"]["removed"] == 2
    assert len(c.get("/api/v1/firewalls").json()["items"]) == 12
    gone = c.get("/api/v1/firewalls", params={"removed": True}).json()["items"]
    assert {g["hostname"] for g in gone} == {"AWS-EDGE-VMFW01", "LAB-FW01"} and all(g["removed_at"] for g in gone)
    simulator["fault"] = "none"
    assert run(c, sim["panorama"])["result"]["added"] == 0
    assert len(c.get("/api/v1/firewalls").json()["items"]) == 14


@pytest.mark.parametrize(
    ("fault", "message"),
    [("auth", "refused the API key"), ("malformed", "valid XML"), ("partial", "busy"), ("passive", "passive Panorama")],
)
def test_failed_sync_changes_nothing_and_says_why(as_user, sim, run, simulator, fault, message):
    c = as_user("firewall-engineer")
    run(c, sim["panorama"])
    simulator["fault"] = fault
    job = run(c, sim["panorama"])
    assert job["status"] == "failed" and message in job["error"]
    assert len(c.get("/api/v1/firewalls").json()["items"]) == 14
    status = c.get(f"/api/v1/integrations/{sim['panorama']}").json()
    assert status["status"] == "error" and message in status["status_detail"]


def test_one_silent_firewall_does_not_stop_the_rest(as_user, sim, run, simulator):
    c = as_user("firewall-engineer")
    simulator["fault"] = "health"
    job = run(c, sim["panorama"])
    assert job["status"] == "succeeded" and job["result"]["health_failed"] == 2
    by = {r["serial"]: r["health"] for r in c.get("/api/v1/firewalls").json()["items"]}
    assert by["0079SIM00003"] == "unknown" and by["0079SIM00001"] == "good"


def test_standalone_and_connection_test(as_user, sim, run):
    c = as_user("firewall-engineer")
    assert "GOA-SITE-FW01" in run(c, sim["panos"], "test")["result"]["system"]
    assert run(c, sim["panos"])["result"]["firewalls"] == 1
    row = c.get("/api/v1/firewalls", params={"integration": str(sim["panos"])}).json()["items"][0]
    assert row["device_groups"][0]["name"] == "vsys1"


def test_engineers_are_told_once(as_user, sim, run, monkeypatch):
    c = as_user("firewall-engineer")
    run(c, sim["panorama"])
    run(c, sim["panorama"])

    def titles():
        return [n["title"] for n in c.get("/api/v1/notifications").json()["items"]]

    assert titles().count("CHN-BR04-FW01 (simulated) is in a critical state") == 1
    offline = [(*f[:5], False, *f[6:]) if f[1] == "BLR-BR01-FW01" else f for f in panos_sim.FIREWALLS]
    monkeypatch.setattr(panos_sim, "FIREWALLS", offline)
    run(c, sim["panorama"])
    run(c, sim["panorama"])
    assert titles().count("BLR-BR01-FW01 (simulated) lost its connection") == 1


def test_health_poll_adds_samples(as_user, sim, run, db):
    c = as_user("firewall-engineer")
    run(c, sim["panorama"])
    firewalls.poll_health(db)
    one = c.get("/api/v1/firewalls", params={"q": "PUN-DC2-FW01"}).json()["items"][0]
    assert len(c.get(f"/api/v1/firewalls/{one['id']}/health").json()) == 2


def test_filters_pages_and_scopes(as_user, sim, run):
    c = as_user("firewall-engineer")
    run(c, sim["panorama"])

    def names(**params):
        return {f["hostname"] for f in c.get("/api/v1/firewalls", params=params).json()["items"]}

    assert names(state="disconnected") == {"DEL-BR02-FW01"}
    assert names(state="out_of_sync") == {"MUM-DMZ-FW01", "MUM-DMZ-FW02", "AZ-HUB-VMFW02"}
    assert names(q="10.20.1.") == {"PUN-DC2-FW01", "PUN-DC2-FW02"}
    assert names(q="100%") == set()
    groups = {s["name"]: s for s in c.get("/api/v1/scopes").json()}
    assert (
        groups["DC-Mumbai"]["firewall_count"] == 2 and groups["DC-Mumbai"]["parent_id"] == groups["Datacenters"]["id"]
    )
    assert names(scope=groups["DMZ"]["id"]) == {"MUM-DMZ-FW01", "MUM-DMZ-FW02"}
    seen, cursor = [], None
    while True:
        page = c.get("/api/v1/firewalls", params={"limit": 5} | ({"cursor": cursor} if cursor else {})).json()
        seen += [f["hostname"] for f in page["items"]]
        if not (cursor := page["next_cursor"]):
            break
    assert len(seen) == len(set(seen)) == 14


def test_export_is_safe_and_recorded(as_user, sim, run, owner_engine):
    c = as_user("firewall-engineer")
    run(c, sim["panorama"])
    with owner_engine.begin() as conn:
        conn.execute(text("UPDATE firewalls SET hostname = '=HYPERLINK(\"http://evil\")' WHERE hostname = 'LAB-FW01'"))
    r = c.get("/api/v1/firewalls/export")
    assert r.headers["content-type"].startswith("text/csv") and "simulated" in r.text
    assert "'=HYPERLINK" in r.text and "\n=HYPERLINK" not in r.text
    assert as_user("viewer").get("/api/v1/firewalls/export").status_code == 403
    event = as_user("auditor").get("/api/v1/audit-events", params={"action": "data."}).json()["items"][0]
    assert event["details"]["rows"] == 14


def test_summary_search_and_dashboard(as_user, sim, run):
    engineer, viewer = as_user("firewall-engineer"), as_user("viewer")
    run(engineer, sim["panorama"])
    s = viewer.get("/api/v1/dashboard/summary").json()["firewalls"]
    assert (s["total"], s["connected"], s["critical"], s["out_of_sync"], s["simulated"]) == (14, 13, 1, 3, 14)
    assert s["releases"][0] == {"release": "10.1", "count": 1, "support": "ended", "ends_on": "2026-03-31"}
    hit = viewer.get("/api/v1/search", params={"q": "hyd-br"}).json()["hits"][0]
    assert hit["kind"] == "firewall" and hit["link"].startswith("/firewalls/")


# -- simulated and live data stay apart


def test_simulated_integration_cannot_be_turned_into_a_live_one(as_user, sim):
    c = as_user("platform-admin")
    row = c.get(f"/api/v1/integrations/{sim['panorama']}").json()
    r = c.put(
        f"/api/v1/integrations/{row['id']}",
        json={"name": "Renamed", "base_url": "https://panorama.example.com", "credential": LIVE["credential"]},
        headers={"If-Match": str(row["version"])},
    ).json()
    assert r["name"] == "Renamed" and r["base_url"] == row["base_url"]
    assert r["data_origin"] == "simulated" and r["credentials"] == []


def test_nobody_can_register_the_simulator_as_live(as_user):
    c = as_user("platform-admin")
    r = c.post("/api/v1/integrations", json=LIVE | {"base_url": "http://panos-sim:8080/panorama"})
    assert r.status_code == 422
    assert c.post("/api/v1/integrations", json=LIVE | {"data_origin": "simulated"}).status_code == 422


def test_production_never_opens_the_simulator(sim, monkeypatch, db):
    from app.modules.firewalls.infrastructure import open_connector
    from connectors.contracts import ConnectorError

    settings = get_settings().model_copy(update={"environment": "production"})
    with pytest.raises(ConnectorError, match="not available"):
        open_connector(settings, integrations.get(db, sim["panorama"]))


def test_live_integration_without_vault_access_explains_itself(as_user, run, monkeypatch):
    import socket

    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 443))]
    )
    c = as_user("platform-admin")
    made = c.post("/api/v1/integrations", json=LIVE).json()
    assert made["data_origin"] == "live"
    job = run(c, made["id"], "test")
    assert job["status"] == "failed" and "Key Vault" in job["error"]


def test_name_that_leads_to_this_machine_is_refused(as_user, run, monkeypatch):
    import socket

    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
    )
    c = as_user("platform-admin")
    made = c.post("/api/v1/integrations", json=LIVE).json()
    assert "not allowed" in run(c, made["id"], "test")["error"]


def test_sync_is_refused_when_it_cannot_work(as_user):
    c = as_user("platform-admin")
    no_credential = c.post("/api/v1/integrations", json=LIVE | {"credential": None}).json()["id"]
    assert c.post(f"/api/v1/integrations/{no_credential}/sync").json()["code"] == "no_credential"
    aws = c.post("/api/v1/integrations", json={"name": "AWS prod", "type": "aws"}).json()["id"]
    assert c.post(f"/api/v1/integrations/{aws}/sync").json()["code"] == "no_connector"


def test_certificate_input(as_user):
    c = as_user("platform-admin")
    for bad in ("hello", "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"):
        r = c.post("/api/v1/integrations", json=LIVE | {"ca_certificate": bad})
        assert r.status_code == 422, bad
