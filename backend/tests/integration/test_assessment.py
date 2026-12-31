import io
from datetime import timedelta

import openpyxl
import panos_sim
import pytest
from sqlalchemy import select, text, update

from app.core.db import get_sessionmaker, utcnow
from app.modules.assessment import application as assessment
from app.modules.assessment.checks import CHECKS
from app.modules.assessment.infrastructure import AssessmentRun, Finding
from app.modules.jobs import application as jobs
from app.modules.policies.infrastructure import PolicyRule, RuleUsageDay

F = "/api/v1/findings"


@pytest.fixture
def scan(queued):
    def _scan(client):
        r = client.post("/api/v1/assessment/run")
        assert r.status_code == 202, r.text
        with get_sessionmaker()() as db:
            jobs.run(db, queued.pop())
        return client.get(f"/api/v1/jobs/{r.json()['id']}").json()

    return _scan


@pytest.fixture
def engineer(as_user, sim, run, scan):
    c = as_user("firewall-engineer")
    run(c, sim["panorama"])
    run(c, sim["panos"])
    assert scan(c)["status"] == "succeeded"
    return c


def found(client, **params):
    r = client.get(F, params={"limit": 200} | params)
    assert r.status_code == 200, r.text
    return r.json()["items"]


def rules(client, check, **params):
    return {f["rule_name"] for f in found(client, check=check, **params)}


def one(client, check, rule):
    return next(f for f in found(client, check=check, q=rule) if f["rule_name"] == rule)


def act(client, f, what, body, version=None):
    return client.post(f"{F}/{f['id']}/{what}", json=body, headers={"If-Match": str(version or f["revision"])})


def events(client, f):
    return client.get(f"{F}/{f['id']}/history").json()["items"]


# -- what the engine finds in the simulated policy


def test_expected_findings(engineer):
    assert rules(engineer, "any-any") == {"DMZ-ANY-ANY"}
    assert rules(engineer, "inbound-unrestricted") == {"DMZ-IN-TEMP", "TMP-VENDOR-RDP"}
    assert rules(engineer, "outbound-unrestricted") == {"BR-GUEST-OUT"}
    # The last one allows everybody except the users, in any zone. That includes the internet.
    assert rules(engineer, "public-ssh") == {"ADMIN-SSH-IN", "DMZ-IN-TEMP", "PAY-MGMT-NOT-USERS"}
    assert rules(engineer, "public-rdp") == {"TMP-VENDOR-RDP", "DMZ-IN-TEMP"}
    assert rules(engineer, "unnecessary-service") == {"PARTNER-FTP"}
    assert rules(engineer, "duplicate") == {"WEB-IN-HTTPS-COPY"}
    assert rules(engineer, "shadowed") == {"BR-HYD-PORTAL", "PAY-FW01-PROBE"}
    assert rules(engineer, "disabled") == {"PAY-OLD-TEST"}
    assert "GLB-ALLOW-DNS" in rules(engineer, "broad-source") and "DC-ALLOW-BACKUP" in rules(
        engineer, "broad-destination"
    )
    assert "PAY-USERS-TO-APP" not in rules(engineer, "no-justification")
    assert rules(engineer, "expired") == set()


def test_every_finding_is_complete(engineer):
    for f in found(engineer):
        assert f["code"].startswith("FND-") and f["rule_id"] and f["category"] and f["severity"]
        assert f["reason"] and f["evidence"] and f["remediation"] and f["status"] == "open"
        assert (f["first_detected_at"] == f["last_detected_at"] and f["firewall_count"] == len(f["firewalls"])) or (
            f["firewall_count"] > 3
        )
    f = one(engineer, "duplicate", "WEB-IN-HTTPS-COPY")
    assert [x["hostname"] for x in f["firewalls"]] == ["MUM-DMZ-FW01", "MUM-DMZ-FW02"]
    assert any("WEB-IN-HTTPS in DMZ" in e["value"] for e in f["evidence"])


def test_zero_hit_needs_complete_proof(engineer):
    unused = rules(engineer, "zero-hit")
    assert {"ERP-OLD-ACCESS", "PAY-DR-APP-TO-DB", "DMZ-IN-TEMP", "WEB-IN-HTTPS-COPY"} == unused

    # SITE-PLC was reset 12 days ago, TMP-VENDOR-RDP is 20 days old, and one firewall of BR-HYD-PORTAL is offline.
    def state(q):
        return engineer.get("/api/v1/rule-usage", params={"q": q}).json()["items"][0]

    assert state("SITE-PLC")["state"] == "never_used" and state("SITE-PLC")["complete"]
    portal = state("BR-HYD-PORTAL")
    assert not portal["complete"] and portal["missing"] == ["DEL-BR02-FW01"]
    assert state("PAY-DR-APP-TO-DB")["state"] == "previously_used"
    f = one(engineer, "zero-hit", "ERP-OLD-ACCESS")
    assert f["remediation"].startswith("Do not remove the rule because of this number alone")


def test_lost_telemetry_does_not_clear_a_finding(engineer, sim, run, scan, monkeypatch):
    f = one(engineer, "zero-hit", "ERP-OLD-ACCESS")
    offline = [(*x[:5], False, *x[6:]) if x[1].startswith("MUM-DC1") else x for x in panos_sim.FIREWALLS]
    monkeypatch.setattr(panos_sim, "FIREWALLS", offline)
    with get_sessionmaker()() as db:  # the last readings are three days old
        db.execute(
            text("UPDATE policy_rules SET hits = replace(hits::text, :now, :old)::jsonb"),
            {"now": f'"read": "{utcnow():%Y-%m-%d}', "old": f'"read": "{utcnow() - timedelta(3):%Y-%m-%d}'},
        )
        db.commit()
    run(engineer, sim["panorama"])
    scan(engineer)
    after = one(engineer, "zero-hit", "ERP-OLD-ACCESS")
    assert after["status"] == "open" and after["detected"]
    assert after["last_detected_at"] == f["last_detected_at"]  # not confirmed today, and not called fixed


def test_usage_windows(engineer):
    s = engineer.get("/api/v1/rule-usage/summary").json()
    by = {w["days"]: w for w in s["windows"]}
    assert [by[d]["unused"] for d in (30, 60, 90, 180)] == sorted(
        (by[d]["unused"] for d in (30, 60, 90, 180)), reverse=True
    )
    assert len({sum(w[k] for k in ("used", "unused", "unknown")) for w in s["windows"]}) == 1

    def names(**p):
        return {r["rule_name"] for r in engineer.get("/api/v1/rule-usage", params={"limit": 200} | p).json()["items"]}

    assert "PAY-BATCH-SFTP" in names(days=30, result="unused")  # last hit 45 days ago
    assert "PAY-BATCH-SFTP" in names(days=60, result="used")
    assert {"SITE-PLC", "TMP-VENDOR-RDP", "BR-HYD-PORTAL"} <= names(days=90, result="unknown")
    assert "PAY-DR-APP-TO-DB" in names(days=180, result="unused", state="previously_used")
    assert len(names(days=90, result="unused")) == by[90]["unused"]


def test_usage_trend_counts_new_hits(engineer, sim, run, db, monkeypatch):
    rule = db.scalar(select(PolicyRule).where(PolicyRule.name == "PAY-APP-TO-DB"))
    path = f"/api/v1/firewall-rules/{rule.id}/usage"
    assert engineer.get(path).json() == []  # the first reading is a starting point, not a day's work
    before = rule.hit_count
    real = panos_sim.time.time
    monkeypatch.setattr(panos_sim.time, "time", lambda: real() + 7_200)
    run(engineer, sim["panorama"])
    db.expire_all()
    now = db.get(PolicyRule, rule.id).hit_count
    assert engineer.get(path).json() == [{"day": utcnow().date().isoformat(), "gained": now - before}] and now > before
    assert engineer.get("/api/v1/rule-usage/summary").json()["days"][0]["rules"] > 10
    assert db.scalar(select(RuleUsageDay.gained).where(RuleUsageDay.rule_id == rule.id)) == now - before


# -- repeated runs


def test_second_run_adds_nothing(engineer, scan):
    before = found(engineer)
    result = scan(engineer)["result"]
    assert (result["new"], result["fixed"], result["returned"]) == (0, 0, 0) and result["still_there"] == len(before)
    after = found(engineer)
    assert [f["id"] for f in after] == [f["id"] for f in before]
    assert after[0]["first_detected_at"] == before[0]["first_detected_at"]
    assert after[0]["last_detected_at"] > before[0]["last_detected_at"]
    assert len(events(engineer, after[0])) == 1


def test_work_on_a_finding_survives_the_next_run(engineer, scan):
    f = one(engineer, "any-any", "DMZ-ANY-ANY")
    act(engineer, f, "status", {"status": "under_review", "comment": "Looking"})
    scan(engineer)
    assert one(engineer, "any-any", "DMZ-ANY-ANY")["status"] == "under_review"


def test_fixed_validated_closed_and_back_again(engineer, sim, run, scan):
    f = one(engineer, "public-ssh", "ADMIN-SSH-IN")
    r = act(engineer, f, "close", {"comment": "Trust me"})
    assert r.status_code == 409 and r.json()["code"] == "still_detected"
    panos_sim.change_policy({"change": {"ADMIN-SSH-IN": {"src": ["NET-PARTNER"]}}})
    run(engineer, sim["panorama"])
    assert scan(engineer)["result"]["fixed"] >= 1
    f = one(engineer, "public-ssh", "ADMIN-SSH-IN")
    assert f["status"] == "fixed" and not f["detected"]
    assert act(engineer, f, "status", {"status": "open"}).json()["code"] == "not_detected"
    assert act(engineer, f, "close", {"comment": ""}).status_code == 422
    closed = act(engineer, f, "close", {"comment": "Source checked on both firewalls"}).json()
    assert closed["status"] == "closed"
    panos_sim.change_policy({})
    run(engineer, sim["panorama"])
    assert scan(engineer)["result"]["returned"] >= 1
    back = one(engineer, "public-ssh", "ADMIN-SSH-IN")
    assert (back["id"], back["status"], back["occurrences"]) == (f["id"], "open", 2)
    assert back["first_detected_at"] == f["first_detected_at"]
    assert [e["kind"] for e in events(engineer, back)] == ["returned", "closed", "fixed", "detected"]


def test_removed_rule_and_edited_details_clear_findings(engineer, sim, run, scan):
    f = one(engineer, "no-owner", "MAIL-IN")
    rule = engineer.get(f"/api/v1/firewall-rules/{f['rule_id']}").json()
    body = {"owner": "Mail team", "business_justification": "Incoming mail"}
    path = f"/api/v1/firewall-rules/{rule['id']}/details"
    assert engineer.put(path, json=body, headers={"If-Match": "1"}).json()["business_justification"] == "Incoming mail"
    panos_sim.change_policy({"remove": ["DMZ-ANY-ANY"]})
    run(engineer, sim["panorama"])
    scan(engineer)
    assert one(engineer, "no-owner", "MAIL-IN")["status"] == "fixed"
    assert one(engineer, "no-justification", "MAIL-IN")["status"] == "fixed"
    gone = one(engineer, "any-any", "DMZ-ANY-ANY")
    assert gone["status"] == "fixed" and gone["rule_removed"]
    assert events(engineer, gone)[0]["details"]["reason"] == "The rule was removed."


def test_expiry_date_from_the_hub(engineer, scan, db):
    db.execute(update(PolicyRule).where(PolicyRule.name == "PARTNER-API").values(expires_on=utcnow().date()))
    db.commit()
    scan(engineer)
    assert rules(engineer, "expired") == set()
    db.execute(
        update(PolicyRule).where(PolicyRule.name == "PARTNER-API").values(expires_on=utcnow().date() - timedelta(1))
    )
    db.commit()
    scan(engineer)
    assert rules(engineer, "expired") == {"PARTNER-API"}


def test_broken_check_does_not_clear_its_findings(engineer, scan, monkeypatch):
    def broken(*_):
        raise RuntimeError("boom")

    monkeypatch.setitem(CHECKS, "any-any", CHECKS["any-any"].__class__(**vars(CHECKS["any-any"]) | {"run": broken}))
    job = scan(engineer)
    assert job["status"] == "failed" and "any-any" in job["error"] and job["result"]["still_there"] > 50
    f = one(engineer, "any-any", "DMZ-ANY-ANY")
    assert f["status"] == "open" and f["detected"]


# -- configuration


def test_checks_can_be_tuned(engineer, as_user, scan):
    analyst = as_user("security-analyst")
    checks = {c["code"]: c for c in analyst.get("/api/v1/assessment/checks").json()}
    assert len(checks) == 17 and checks["any-any"]["revision"] == 0
    path = "/api/v1/assessment/checks/"
    body = {"enabled": True, "severity": "critical", "params": {"widest_allowed_prefix": 8}}
    assert engineer.put(path + "broad-source", json=body, headers={"If-Match": "0"}).status_code == 403
    assert analyst.put(path + "broad-source", json=body, headers={"If-Match": "0"}).json()["revision"] == 1
    assert analyst.put(path + "broad-source", json=body, headers={"If-Match": "0"}).status_code == 412
    bad = analyst.put(path + "public-ssh", json=body | {"params": {"ports": ["ssh"]}}, headers={"If-Match": "0"})
    assert bad.status_code == 422 and "not a port" in bad.json()["detail"]
    off = {"enabled": False, "severity": "low", "params": {}}
    assert analyst.put(path + "no-owner", json=off, headers={"If-Match": "0"}).status_code == 200
    louder = {"enabled": True, "severity": "high", "params": {}}
    analyst.put(path + "disabled", json=louder, headers={"If-Match": "0"})
    scan(engineer)
    assert "GLB-ALLOW-DNS" not in {f["rule_name"] for f in found(engineer, check="broad-source", status="active")}
    assert found(engineer, check="no-owner", status="active") == []
    f = one(engineer, "disabled", "PAY-OLD-TEST")
    assert f["severity"] == "high" and events(engineer, f)[0]["kind"] == "severity"
    audit = as_user("auditor").get("/api/v1/audit-events", params={"action": "check."}).json()["items"]
    assert len(audit) == 3 and audit[-1]["details"]["after"]["params"] == {"widest_allowed_prefix": 8}


def test_internet_zones_setting(engineer, as_user, scan, db, owner_engine):
    admin = as_user("platform-admin")
    key = "/api/v1/settings/assessment.internet_zones"
    assert admin.put(key, json={"value": "outside"}, headers={"If-Match": "1"}).status_code == 200
    with owner_engine.begin() as c:
        c.execute(update(AssessmentRun).values(started_at=AssessmentRun.started_at - timedelta(minutes=3)))
    assert assessment.is_due(db)
    scan(engineer)
    assert rules(engineer, "public-ssh", status="active") == {"PAY-MGMT-NOT-USERS"}  # its zone is any


# -- schedule


def test_when_an_assessment_is_due(as_user, sim, run, scan, db, owner_engine):
    assert not assessment.is_due(db)  # nothing to look at yet
    c = as_user("firewall-engineer")
    run(c, sim["panorama"])
    db.rollback()
    assert assessment.is_due(db)
    scan(c)

    def back(minutes):
        db.rollback()
        with owner_engine.begin() as c:
            c.execute(update(AssessmentRun).values(started_at=AssessmentRun.started_at - timedelta(minutes=minutes)))

    db.rollback()
    assert not assessment.is_due(db)
    run(c, sim["panorama"])
    db.rollback()
    assert not assessment.is_due(db)  # new data, but the last run was seconds ago
    back(3)
    assert assessment.is_due(db)
    scan(c)
    back(60 * 24)
    assert assessment.is_due(db)  # a new day: dates may have passed


# -- workflow


def test_assign_comment_and_request_remediation(engineer, as_user):
    analyst = as_user("security-analyst")
    people = {p["display_name"]: p["id"] for p in engineer.get(f"{F}/assignees").json()}
    me = analyst.get("/api/v1/me").json()
    assert me["display_name"] in people and len(people) == 2
    f = one(engineer, "any-any", "DMZ-ANY-ANY")
    f = act(engineer, f, "assign", {"user_id": people[me["display_name"]]}).json()
    assert f["assignee"]["display_name"] == me["display_name"]
    assert [x["id"] for x in found(analyst, assignee="me")] == [f["id"]]
    assert act(engineer, f, "assign", {"user_id": None}, version=1).status_code == 412
    told = [n["title"] for n in analyst.get("/api/v1/notifications").json()["items"]]
    assert f"{f['code']} was assigned to you" in told
    engineer.post(f"{F}/{f['id']}/comments", json={"comment": "Seen in the incident review"})
    assert one(engineer, "any-any", "DMZ-ANY-ANY")["revision"] == f["revision"]  # a comment blocks nobody
    assert act(engineer, f, "status", {"status": "remediation_requested"}).status_code == 422
    body = {"status": "remediation_requested", "comment": "Split it", "ticket": "CHG0050001", "due_on": "2099-01-31"}
    f = act(engineer, f, "status", body).json()
    assert (f["status"], f["ticket"], f["due_on"]) == ("remediation_requested", "CHG0050001", "2099-01-31")
    kinds = [(e["kind"], e["actor"] is not None) for e in events(engineer, f)]
    assert kinds == [("status", True), ("comment", True), ("assigned", True), ("detected", False)]
    assert found(engineer, q="CHG0050001")[0]["id"] == f["id"]


def test_exception_needs_a_second_person_and_an_end(engineer, as_user, scan, db):
    approver = as_user("change-approver")
    f = one(engineer, "public-ssh", "ADMIN-SSH-IN")
    soon = (utcnow().date() + timedelta(30)).isoformat()
    assert act(engineer, f, "exception", {"reason": "short", "until": soon}).status_code == 422
    far = {"reason": "Supplier needs it until the VPN is ready", "until": "2099-01-01"}
    assert "365 days" in act(engineer, f, "exception", far).json()["detail"]
    f = act(engineer, f, "exception", far | {"until": soon}).json()
    assert f["status"] == "exception_requested" and f["exception"]["approved_by"] is None
    assert act(engineer, f, "exception/decision", {"approve": True}).status_code == 403
    assert act(approver, f, "exception/decision", {"approve": False}).status_code == 422
    f = act(approver, f, "exception/decision", {"approve": True, "comment": "Until the VPN is ready"}).json()
    assert f["status"] == "accepted" and f["exception"]["approved_by"]
    scan(engineer)
    assert one(engineer, "public-ssh", "ADMIN-SSH-IN")["status"] == "accepted"
    assert f["id"] not in {x["id"] for x in found(engineer, status="active")}
    db.execute(update(Finding).where(Finding.id == f["id"]).values(exception_until=utcnow().date() - timedelta(1)))
    db.commit()
    scan(engineer)
    f = one(engineer, "public-ssh", "ADMIN-SSH-IN")
    assert f["status"] == "open" and events(engineer, f)[0]["kind"] == "exception_ended"


def test_requester_cannot_approve_even_with_both_rights(engineer, db):
    f = one(engineer, "any-any", "DMZ-ANY-ANY")
    soon = (utcnow().date() + timedelta(30)).isoformat()
    f = act(engineer, f, "exception", {"reason": "Needed for the migration", "until": soon}).json()
    db.execute(
        text(
            "INSERT INTO user_roles (id, user_id, role_id, source) SELECT gen_random_uuid(), u.id, r.id, 'manual' "
            "FROM users u, roles r WHERE u.id = (SELECT exception_requested_by FROM findings WHERE id = :f) "
            "AND r.code = 'change_approver'"
        ),
        {"f": f["id"]},
    )
    db.commit()
    r = act(engineer, f, "exception/decision", {"approve": True})
    assert r.status_code == 403 and "other than the requester" in r.json()["detail"]


def test_exception_ends_when_the_rule_changes(engineer, as_user, sim, run, scan):
    f = (
        one(engineer, "broad-source", "BR-USERS-TO-DC")
        if "BR-USERS-TO-DC" in rules(engineer, "broad-source")
        else one(engineer, "broad-destination", "BR-USERS-TO-DC")
    )
    soon = (utcnow().date() + timedelta(30)).isoformat()
    f = act(engineer, f, "exception", {"reason": "All branches need all sites", "until": soon}).json()
    act(as_user("change-approver"), f, "exception/decision", {"approve": True})
    panos_sim.change_policy({"change": {"BR-USERS-TO-DC": {"app": ["any"]}}})
    run(engineer, sim["panorama"])
    scan(engineer)
    f = engineer.get(f"{F}/{f['id']}").json()
    assert f["status"] == "open" and "rule changed" in events(engineer, f)[0]["details"]["reason"]


def test_viewer_reads_and_changes_nothing(engineer, as_user):
    viewer = as_user("viewer")
    f = one(viewer, "any-any", "DMZ-ANY-ANY")
    for what, body in (
        ("assign", {"user_id": None}), ("comments", {"comment": "x"}), ("status", {"status": "under_review"}),
        ("close", {"comment": "xxx"}), ("exception", {"reason": "x" * 20, "until": "2027-01-01"}),
        ("exception/decision", {"approve": True}),
    ):  # fmt: skip
        assert act(viewer, f, what, body).status_code == 403, what
    assert viewer.post("/api/v1/assessment/run").status_code == 403


def test_history_cannot_be_rewritten(engineer, db):
    for statement in ("UPDATE finding_events SET comment = 'x'", "DELETE FROM finding_events", "DELETE FROM findings"):
        with pytest.raises(Exception, match="permission denied"):
            db.execute(text(statement))
        db.rollback()


# -- dashboard and export


def test_dashboard_numbers_agree_with_the_list(engineer):
    s = engineer.get("/api/v1/assessment/summary").json()
    active = found(engineer, status="active")
    for level in ("critical", "high", "medium", "low", "info"):
        assert s["severity"][level] == sum(f["severity"] == level for f in active)
    assert s["rules"] == 41 and s["unused_90_days"] == s["check"]["zero-hit"] and s["check"]["duplicate"] == 1
    worst = s["firewalls"][0]
    mine = found(engineer, status="active", firewall=worst["id"])
    assert worst["severity"]["critical"] == sum(f["severity"] == "critical" for f in mine) > 0
    assert [e["environment"] for e in s["environments"]] == [None]
    points = engineer.get("/api/v1/assessment/trend").json()
    assert len(points) == 1 and points[0]["severity"] == s["severity"]


def test_filters_and_export(engineer, as_user):
    assert {f["category"] for f in found(engineer, category="Exposure")} == {"Exposure"}
    code = one(engineer, "any-any", "DMZ-ANY-ANY")["code"]
    assert [f["code"] for f in found(engineer, q=code.lower())] == [code]
    ranks = [("critical", "high", "medium", "low", "info").index(f["severity"]) for f in found(engineer)]
    assert ranks == sorted(ranks)
    assert engineer.get(F, params={"assignee": "nobody"}).status_code == 422
    r = engineer.get(f"{F}/export", params={"severity": "critical"})
    rows = list(openpyxl.load_workbook(io.BytesIO(r.content)).active.iter_rows(values_only=True))
    assert {"Rule ID", "Firewall Name", "Risk Severity", "Evidence", "Finding Status"} <= set(rows[0])
    assert len(rows) - 1 == engineer.get(f"{F}/count", params={"severity": "critical"}).json()["count"]
    assert as_user("viewer").get(f"{F}/export").status_code == 403


def test_critical_findings_are_announced_once(engineer, scan):
    scan(engineer)
    titles = [n["title"] for n in engineer.get("/api/v1/notifications").json()["items"]]
    assert sum("critical finding" in t for t in titles) == 1
