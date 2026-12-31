import io
import json

import openpyxl
import panos_sim
import pytest
from sqlalchemy import select, text, update

from app.core.db import utcnow
from app.modules.integrations import application as integrations
from app.modules.integrations.infrastructure import Integration
from app.modules.jobs import application as jobs
from app.modules.policies import application as policies
from app.modules.policies.infrastructure import PolicySnapshot, RuleEvent

RULES = "/api/v1/firewall-rules"


@pytest.fixture
def engineer(as_user, sim, run):
    c = as_user("firewall-engineer")
    assert run(c, sim["panorama"])["status"] == "succeeded"
    return c


def names(client, **params):
    r = client.get(RULES, params={"limit": 200} | params)
    assert r.status_code == 200, r.text
    return [x["name"] for x in r.json()["items"]]


def one(client, name):
    return next(r for r in client.get(RULES, params={"q": name}).json()["items"] if r["name"] == name)


# -- what is stored


def test_every_field_of_a_rule(engineer):
    r = one(engineer, "PAY-APP-TO-DB")
    assert r["device_group"] == "DC-Mumbai" and r["kind"] == "security" and r["rule_type"] == "universal"
    assert [f["hostname"] for f in r["firewalls"]] == ["MUM-DC1-FW01", "MUM-DC1-FW02"] and r["firewall_count"] == 2
    assert (r["source_zones"], r["destination_zones"]) == (["pay-app"], ["pay-db"])
    assert (r["sources"], r["destinations"]) == (["NET-PAY-APP", "NET-PAY-APP-V6"], ["H-PAY-DB-01"])
    assert (r["applications"], r["services"], r["action"]) == (["oracle"], ["TCP-ORACLE"], "allow")
    assert r["security_profile"] == "Group: Strict" and r["enabled"] and r["uuid"] and r["last_hit_at"]
    assert r["description"].startswith("CHG0040113") and r["data_origin"] == "simulated"
    assert r["owner"] is r["application_name"] is r["expires_on"] is None


def test_nat_rule(engineer):
    r = one(engineer, "NAT-WEB-IN")
    assert (r["kind"], r["action"], r["rule_type"]) == ("nat", None, "ipv4")
    assert (r["translated_destinations"], r["translated_port"]) == (["H-WEB-01"], "8443")
    assert one(engineer, "NAT-BR-INTERNET")["translated_sources"] == ["interface ethernet1/1"]


def test_hit_counts(engineer):
    r = one(engineer, "PAY-APP-TO-DB")
    detail = engineer.get(f"{RULES}/{r['id']}").json()
    assert len(detail["hits"]) == 2 and detail["hits"][0]["count"] == detail["hits"][1]["count"]
    assert r["hit_count"] == detail["hits"][0]["count"]  # a pair counts once
    assert one(engineer, "ERP-OLD-ACCESS")["hit_count"] == 0
    shared = engineer.get(f"{RULES}/{one(engineer, 'GLB-ALLOW-DNS')['id']}").json()
    silent = next(h for h in shared["hits"] if h["firewall"]["hostname"] == "DEL-BR02-FW01")
    assert silent["count"] is None and shared["firewall_count"] == 13


def test_order_is_the_order_of_evaluation(engineer):
    fw = engineer.get("/api/v1/firewalls", params={"q": "MUM-DC1-FW01"}).json()["items"][0]
    got = names(engineer, firewall=fw["id"], kind="security")
    assert got[:4] == ["GLB-BLOCK-QUARANTINE", "GLB-ALLOW-DNS", "GLB-ALLOW-NTP", "DC-ALLOW-SYSLOG"]
    assert got[5] == "PAY-USERS-TO-APP" and got[-1] == "GLB-DENY-ALL"
    assert "WEB-IN-HTTPS" not in got and "PAY-FW01-PROBE" in got
    other = engineer.get("/api/v1/firewalls", params={"q": "MUM-DC1-FW02"}).json()["items"][0]
    assert "PAY-FW01-PROBE" not in names(engineer, firewall=other["id"])  # limited to the first firewall


def test_pages_hold_every_rule_once(engineer):
    seen, cursor = [], None
    while True:
        page = engineer.get(RULES, params={"limit": 7} | ({"cursor": cursor} if cursor else {})).json()
        seen += [r["id"] for r in page["items"]]
        if not (cursor := page["next_cursor"]):
            break
    assert len(seen) == len(set(seen)) == 37


def test_standalone_rules_and_two_systems_side_by_side(engineer, sim, run):
    result = run(engineer, sim["panos"])["result"]
    assert (result["security_rules"], result["nat_rules"]) == (3, 1)
    assert set(names(engineer, integration=sim["panos"])) == {"SITE-TO-DC", "SITE-PLC", "SITE-DENY", "NAT-SITE-OUT"}
    assert one(engineer, "SITE-PLC")["rulebase"] == "local"


# -- search


def test_address_search_follows_objects_and_groups(engineer):
    found = names(engineer, destination="10.10.41.15", include_any=False)
    assert "PAY-APP-TO-DB" in found and "PAY-USERS-TO-APP" not in found
    assert "BR-USERS-TO-DC" in found  # 10.0.0.0/8 contains it
    # Through the group G-WEB, and through the translated address of a NAT rule.
    assert set(names(engineer, destination="10.10.60.11", include_any=False)) >= {"PARTNER-API", "NAT-WEB-IN"}
    assert "PAY-BATCH-SFTP" in names(engineer, source="10.10.42.15", include_any=False)
    assert "PAY-BATCH-SFTP" not in names(engineer, source="10.10.42.40", include_any=False)
    assert "PAY-APP-TO-DB" in names(engineer, source="2001:db8:40::9", include_any=False)


def test_any_is_included_unless_asked_not_to(engineer):
    assert "GLB-DENY-ALL" in names(engineer, destination="10.10.41.15")
    assert "GLB-DENY-ALL" not in names(engineer, destination="10.10.41.15", include_any=False)


def test_the_same_name_means_another_address_in_another_group(engineer):
    assert "PAY-DR-APP-TO-DB" in names(engineer, source="10.20.40.7", include_any=False)
    assert "PAY-DR-APP-TO-DB" not in names(engineer, source="10.10.40.7", include_any=False)


def test_negated_source(engineer):
    assert "PAY-MGMT-NOT-USERS" not in names(engineer, source="10.50.1.1")
    assert "PAY-MGMT-NOT-USERS" in names(engineer, source="10.60.1.1")


def test_port_and_application_search(engineer):
    assert "PAY-APP-TO-DB" in names(engineer, port="1523", include_any=False)
    assert "PAY-DR-APP-TO-DB" not in names(engineer, port="1523", include_any=False)
    assert names(engineer, port="udp/123", include_any=False) == ["GLB-ALLOW-NTP"]
    assert "DMZ-ANY-ANY" in names(engineer, port="tcp/9999")
    assert set(names(engineer, application="oracle", include_any=False)) == {
        "PAY-APP-TO-DB", "PAY-DR-APP-TO-DB", "PAY-DR-REPLICATION",
    }  # fmt: skip
    assert "ERP-OLD-ACCESS" in names(engineer, application="oracle")


@pytest.mark.parametrize(
    "params", [{"source": "web"}, {"destination": "10.1.1"}, {"port": "http"}, {"port": "99999"}, {"source": "'; --"}]
)
def test_bad_search_input_is_explained(engineer, params):
    r = engineer.get(RULES, params=params)
    assert r.status_code == 422 and "such as" in r.json()["detail"]


def test_filters(engineer, sim):
    assert set(names(engineer, kind="nat")) == {"NAT-WEB-IN", "NAT-MAIL-IN", "NAT-WEB-OUT", "NAT-BR-INTERNET"}
    denied = names(engineer, action="deny")
    assert set(denied) == {"GLB-BLOCK-QUARANTINE", "PAY-QUARANTINE", "AZ-DATA-OUT", "GLB-DENY-ALL"}
    assert names(engineer, enabled=False) == ["PAY-OLD-TEST"]
    assert set(names(engineer, usage="never")) == {
        "ERP-OLD-ACCESS", "TMP-VENDOR-RDP", "PAY-OLD-TEST", "WEB-IN-HTTPS-COPY", "BR-HYD-PORTAL",
    }  # fmt: skip
    assert "PAY-APP-TO-DB" in names(engineer, q="payments")
    assert names(engineer, q="100%") == []
    fw = engineer.get("/api/v1/firewalls", params={"q": "AWS-EDGE"}).json()["items"][0]
    edit = {"metadata": {"environment": "production"}}
    assert engineer.put(f"/api/v1/firewalls/{fw['id']}", json=edit, headers={"If-Match": "1"}).status_code == 200
    here = names(engineer, environment="production")
    assert "AWS-APP-OUT" in here and "GLB-DENY-ALL" in here and "PAY-APP-TO-DB" not in here
    assert names(engineer, environment="uat") == []
    assert engineer.get(f"{RULES}/count", params={"kind": "nat"}).json() == {"count": 4}


def test_summary_and_global_search(engineer, as_user):
    s = engineer.get(f"{RULES}/summary").json()
    assert (s["security"], s["nat"], s["disabled"], s["never_hit"], s["simulated"]) == (33, 4, 1, 4, 37)
    assert s["unresolved_addresses"] == 2 and s["unresolved_services"] >= 3
    hits = as_user("viewer").get("/api/v1/search", params={"q": "pay-app-to"}).json()["hits"]
    assert hits[0]["kind"] == "rule" and hits[0]["link"].startswith("/firewalls/rules/")
    by_address = engineer.get("/api/v1/search", params={"q": "10.10.41.15"}).json()["hits"]
    assert all(h["title"] != "GLB-DENY-ALL" for h in by_address) and by_address


def test_detail_explains_names(engineer):
    d = engineer.get(f"{RULES}/{one(engineer, 'PAY-DR-APP-TO-DB')['id']}").json()
    assert d["addresses"]["NET-PAY-APP"]["value"] == "10.20.40.0/24"  # the one of its own group
    assert d["service_objects"]["TCP-ORACLE"]["value"] == "tcp/1521"
    assert d["provider_attributes"]["log-setting"] == "LFP-SIEM"
    q = engineer.get(f"{RULES}/{one(engineer, 'PAY-QUARANTINE')['id']}").json()
    assert q["unresolved_addresses"] == ["DG-QUARANTINE"]


def test_objects_and_templates(engineer):
    found = engineer.get("/api/v1/policy-objects", params={"q": "10.10.41.0"}).json()["items"]
    assert [o["name"] for o in found] == ["NET-PAY-DB"]
    groups = engineer.get("/api/v1/policy-objects", params={"kind": "address_group", "q": "H-DNS-01"}).json()["items"]
    assert groups[0]["members"] == ["H-DNS-01", "H-DNS-02"]
    templates = engineer.get("/api/v1/policy-templates").json()
    stack = next(t for t in templates if t["name"] == "STK-DC-PUNE")
    assert stack["members"] == ["TPL-DC-NETWORK", "TPL-BASE"]
    assert [f["hostname"] for f in stack["firewalls"]] == ["PUN-DC2-FW01", "PUN-DC2-FW02"]
    assert sum(t["kind"] == "template" for t in templates) == 4


# -- history


def test_history_of_a_rule(engineer, sim, run):
    rule = one(engineer, "WEB-IN-HTTPS")
    path = f"{RULES}/{rule['id']}/history"
    assert engineer.get(path).json()["items"] == []  # the first synchronisation is not a change
    assert run(engineer, sim["panorama"])["result"]["rules_changed"] == 0
    panos_sim.change_policy({"change": {"WEB-IN-HTTPS": {"action": "deny", "src": ["NET-PARTNER"]}}})
    assert run(engineer, sim["panorama"])["result"]["rules_changed"] == 1
    event = engineer.get(path).json()["items"][0]
    assert event["kind"] == "changed" and event["actor"] is None
    assert event["changes"] == {
        "sources": {"before": ["any"], "after": ["NET-PARTNER"]},
        "action": {"before": "allow", "after": "deny"},
    }
    assert "WEB-IN-HTTPS" in names(engineer, source="198.51.100.3", include_any=False)
    panos_sim.change_policy({"remove": ["WEB-IN-HTTPS"]})
    result = run(engineer, sim["panorama"])["result"]
    assert (result["rules_removed"], result["rules_changed"]) == (1, 0)  # the rules below moved up: not a change
    assert "WEB-IN-HTTPS" not in names(engineer) and names(engineer, removed=True) == ["WEB-IN-HTTPS"]
    panos_sim.change_policy({})
    run(engineer, sim["panorama"])
    assert [e["kind"] for e in engineer.get(path).json()["items"]] == ["returned", "removed", "changed"]
    assert one(engineer, "WEB-IN-HTTPS")["id"] == rule["id"]


def test_rule_added_after_the_first_synchronisation(as_user, sim, run):
    c = as_user("firewall-engineer")
    panos_sim.change_policy({"remove": ["MAIL-IN", "WEB-IN-HTTPS"]})
    run(c, sim["panorama"])
    panos_sim.change_policy({})
    job = run(c, sim["panorama"])
    assert job["status"] == "succeeded" and job["result"]["rules_added"] == 2
    events = c.get(f"{RULES}/{one(c, 'MAIL-IN')['id']}/history").json()["items"]
    assert [e["kind"] for e in events] == ["added"]


def test_details_are_kept_in_the_hub(engineer, sim, run, as_user):
    rule = one(engineer, "PAY-APP-TO-DB")
    path = f"{RULES}/{rule['id']}/details"
    body = {"owner": "Payments team", "application_name": "Payments", "expires_on": "2026-01-31"}
    assert engineer.put(path, json=body).status_code == 428
    assert as_user("viewer").put(path, json=body, headers={"If-Match": "1"}).status_code == 403
    r = engineer.put(path, json=body, headers={"If-Match": "1"})
    assert r.status_code == 200 and r.json()["revision"] == 2
    assert engineer.put(path, json=body, headers={"If-Match": "1"}).status_code == 412
    run(engineer, sim["panorama"])
    after = one(engineer, "PAY-APP-TO-DB")
    assert (after["owner"], after["application_name"], after["expires_on"]) == tuple(body.values())
    assert names(engineer, expired=True) == ["PAY-APP-TO-DB"] == names(engineer, q="Payments team")
    event = engineer.get(f"{RULES}/{rule['id']}/history").json()["items"][0]
    assert event["kind"] == "details" and event["actor"]
    audit = as_user("auditor").get("/api/v1/audit-events", params={"action": "rule."}).json()["items"]
    assert audit[0]["details"]["rule"] == "PAY-APP-TO-DB"


def test_policy_copies(engineer, sim, run, as_user):
    run(engineer, sim["panorama"])
    copies = engineer.get("/api/v1/policy-snapshots").json()["items"]
    assert len(copies) == 1 and copies[0]["rules"] == 37  # nothing changed, so no second copy
    panos_sim.change_policy({"change": {"MAIL-IN": {"disabled": True}}})
    run(engineer, sim["panorama"])
    copies = engineer.get("/api/v1/policy-snapshots").json()["items"]
    assert len(copies) == 2
    path = f"/api/v1/policy-snapshots/{copies[0]['id']}/download"
    r = engineer.get(path)
    assert "attachment" in r.headers["content-disposition"] and "PAY-APP-TO-DB" in r.text
    assert as_user("viewer").get(path).status_code == 403


def test_retention(engineer, sim, run, db):
    panos_sim.change_policy({"change": {"MAIL-IN": {"disabled": True}}})
    run(engineer, sim["panorama"])
    with db.begin():
        db.execute(update(Integration).values(description="x"))
    assert policies.purge(db, history_days=30, snapshot_days=30) == {"rule_history": 0, "policy_snapshots": 0}
    assert policies.purge(db, history_days=-1, snapshot_days=-1) == {"rule_history": 1, "policy_snapshots": 1}
    db.commit()
    assert len(list(db.scalars(select(PolicySnapshot)))) == 1  # the newest always stays
    assert not list(db.scalars(select(RuleEvent)))


# -- export


def test_excel_export(engineer, as_user, owner_engine):
    with owner_engine.begin() as c:
        c.execute(text("UPDATE policy_rules SET description = '=1+1' WHERE name = 'MAIL-IN'"))
    r = engineer.get(f"{RULES}/export", params={"scope": one(engineer, "MAIL-IN")["scope_id"], "kind": "security"})
    assert ".xlsx" in r.headers["content-disposition"]
    sheet = openpyxl.load_workbook(io.BytesIO(r.content)).active
    rows = list(sheet.iter_rows(values_only=True))
    head = rows[0]
    assert {"Firewall Name", "Rule UUID", "Hit Count", "Rule Owner", "Expiry Date"} <= set(head) and len(rows) == 9
    mail = next(row for row in rows if "MAIL-IN" in row)
    assert isinstance(mail[head.index("Hit Count")], int)
    cell = sheet.cell(rows.index(mail) + 1, head.index("Rule Description") + 1)
    assert cell.value == "=1+1" and cell.data_type == "s"  # text, not a formula
    assert engineer.get(f"{RULES}/export", params={"format": "csv"}).text.count("\n") == 38
    assert as_user("viewer").get(f"{RULES}/export").status_code == 403


# -- synchronisation


def _due(db):
    db.rollback()
    return [i.id for i in integrations.ready_to_sync(db, due=True)]


def _tick(db, queued):
    """What the worker does every minute, followed by the jobs it queued."""
    for i in _due(db):
        jobs.start(db, "integration.sync", queued.append, integration_id=i)
    while queued:
        jobs.run(db, queued.pop())


def _make_due(db):
    db.execute(update(Integration).values(next_sync_at=utcnow()))
    db.commit()


def test_schedule_follows_the_interval(engineer, sim, db, queued):
    assert set(_due(db)) == {sim["panos"], sim["servicenow"]}  # the Panorama was synchronised a moment ago
    _tick(db, queued)
    assert _due(db) == []
    row = db.get(Integration, sim["panorama"])
    assert 58 < (row.next_sync_at - utcnow()).total_seconds() / 60 <= 60


def test_interval_can_be_changed_and_switched_off(engineer, as_user, sim, db):
    admin = as_user("platform-admin")
    path = f"/api/v1/integrations/{sim['panorama']}"
    row = admin.get(path).json()
    body = {"name": row["name"], "sync_interval_minutes": 15}
    r = admin.put(path, json=body, headers={"If-Match": str(row["version"])}).json()
    assert r["sync_interval_minutes"] == 15 and r["next_sync_at"]
    r = admin.put(path, json=body | {"sync_interval_minutes": 0}, headers={"If-Match": str(r["version"])}).json()
    assert r["next_sync_at"] is None and sim["panorama"] not in _due(db)
    bad = admin.put(path, json=body | {"sync_interval_minutes": 1}, headers={"If-Match": str(r["version"])})
    assert bad.status_code == 422


def test_failure_is_retried_reported_once_and_recovers(engineer, sim, db, queued, simulator):
    simulator["fault"] = "malformed"
    history = f"/api/v1/jobs?job_type=integration.sync&integration={sim['panorama']}"
    for minutes in (1, 5, 15, 60):
        _make_due(db)
        _tick(db, queued)
        row = db.get(Integration, sim["panorama"], populate_existing=True)
        assert minutes - 1 < (row.next_sync_at - utcnow()).total_seconds() / 60 <= minutes
        assert row.status == "error"
    items = engineer.get(history).json()["items"]
    assert [(j["trigger"], j["attempt"], j["status"]) for j in items[:4]] == [
        ("retry", 4, "failed"), ("retry", 3, "failed"), ("retry", 2, "failed"), ("schedule", 1, "failed"),
    ]  # fmt: skip
    assert "valid XML" in items[0]["error"]
    told = [n["title"] for n in engineer.get("/api/v1/notifications").json()["items"]]
    assert told.count("Synchronisation failed: Simulated Panorama (simulated)") == 1
    simulator["fault"] = "none"
    _make_due(db)
    _tick(db, queued)
    last = engineer.get(history).json()["items"][0]
    assert (last["trigger"], last["attempt"], last["status"]) == ("schedule", 1, "succeeded")


def test_refused_key_is_not_tried_again(engineer, sim, db, queued, simulator):
    simulator["fault"] = "auth"
    _make_due(db)
    _tick(db, queued)
    row = db.get(Integration, sim["panorama"], populate_existing=True)
    assert (row.next_sync_at - utcnow()).total_seconds() > 3000  # repeating it could lock the account


def test_rules_that_cannot_be_read_do_not_hide_the_firewalls(as_user, sim, run, simulator):
    c = as_user("firewall-engineer")
    simulator["fault"] = "rules"
    job = run(c, sim["panorama"])
    assert job["status"] == "failed" and "firewalls were updated" in job["error"] and job["result"]["firewalls"] == 14
    assert len(c.get("/api/v1/firewalls").json()["items"]) == 14 and names(c) == []
    simulator["fault"] = "none"
    run(c, sim["panorama"])
    before = names(c)
    simulator["fault"] = "rules"
    run(c, sim["panorama"])
    assert names(c) == before  # the last good copy stays


def test_silent_firewall_keeps_its_last_hit_count(engineer, sim, run, simulator):
    before = engineer.get(f"{RULES}/{one(engineer, 'PAY-DR-APP-TO-DB')['id']}").json()["hits"]
    simulator["fault"] = "hits"
    job = run(engineer, sim["panorama"])
    assert job["status"] == "succeeded" and job["result"]["hit_counts_failed"] == 2
    after = engineer.get(f"{RULES}/{one(engineer, 'PAY-DR-APP-TO-DB')['id']}").json()["hits"]
    assert after[0] == before[0] and after[1]["read_at"] > before[1]["read_at"]


def test_second_copy_of_a_running_synchronisation_is_refused(engineer, sim, queued):
    path = f"/api/v1/integrations/{sim['panorama']}/sync"
    assert engineer.post(path).status_code == 202
    assert engineer.post(path).json()["code"] == "job_active"


# -- secrets


def test_no_secret_reaches_the_database_the_api_or_the_log(as_user, sim, run, owner_engine, capfd):
    engineer = as_user("firewall-engineer")
    run(engineer, sim["panorama"])
    run(engineer, sim["panos"])
    secrets = ("NOT-A-REAL-SECRET", panos_sim.KEY)
    pages = [
        "/api/v1/integrations", "/api/v1/jobs", RULES, "/api/v1/policy-objects", "/api/v1/policy-templates",
        "/api/v1/firewalls", f"{RULES}/export?format=csv",
    ]  # fmt: skip
    pages += [
        f"/api/v1/policy-snapshots/{s['id']}/download" for s in engineer.get("/api/v1/policy-snapshots").json()["items"]
    ]
    shown = "".join(engineer.get(p).text for p in pages)
    with owner_engine.connect() as c:
        tables = c.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")).scalars().all()
        stored = "".join(json.dumps([str(r) for r in c.execute(text(f'SELECT * FROM "{t}"'))]) for t in tables)
    logged = "".join(capfd.readouterr())
    for secret in secrets:
        assert secret not in shown and secret not in stored and secret not in logged
    assert "PAY-APP-TO-DB" in stored  # the check looks at real content
