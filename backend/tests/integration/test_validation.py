"""From a ticket to a report for each rule, with the simulated firewalls and the example network map."""

import base64
import io
import json
import re
from datetime import timedelta

import network_data
import openpyxl
import pytest
import snow_sim
from sqlalchemy import select, text, update
from sqlalchemy.exc import ProgrammingError

from app.core.db import utcnow
from app.modules.firewalls.infrastructure import Firewall, FirewallScope, Scope
from app.modules.identity.infrastructure import User
from app.modules.tickets.infrastructure import Ticket, TicketRule
from app.modules.validation import application as validation
from app.modules.validation.infrastructure import RuleValidation
from tests.conftest import ROOT

T = "/api/v1/tickets"
EXAMPLE = (ROOT / "docs" / "examples" / "network-map-example.xlsx").read_bytes()
ONE, TWO = "RITM0099001", "RITM0099002"
STANDARDS = {
    "environments": [
        {"source": a, "destination": b, "decision": d}
        for a, b, d in [
            ("production", "production", "allowed"), ("dr", "production", "allowed"), ("production", "dr", "allowed"),
            ("production", "internet", "allowed"), ("dr", "internet", "review"), ("internet", "production", "review"),
            ("uat", "uat", "allowed"),
        ]
    ],
    "ports": [{"service": "tcp/23", "name": "Telnet", "decision": "blocked"}, {"service": "tcp/22", "decision": "review"}],
    "other_ports": "allowed", "ssl_bypass": "blocked", "inspection_internet": "required",
    "inspection_internal": "required", "permanent_access": "allowed", "max_days": 365, "justification_length": 10,
}  # fmt: skip


def _file(content=EXAMPLE, **more):
    return {"name": "map.xlsx", "content": base64.b64encode(content).decode(), "simulated": True, "save": True} | more


@pytest.fixture
def admin(as_user, sim):
    return as_user("platform-admin")


@pytest.fixture
def standards(admin):
    def _set(**changes):
        version = admin.get("/api/v1/network-standards").json()["version"]
        r = admin.put("/api/v1/network-standards", json={"content": STANDARDS | changes, "comment": "For the test"},
                      headers={"If-Match": str(version)})  # fmt: skip
        assert r.status_code == 200, r.text
        return r.json()

    return _set


@pytest.fixture
def ready(admin, engineer, run, sim, standards):
    """Firewalls synchronised, networks on the map, standards set."""
    assert run(engineer, sim["panorama"])["status"] == "succeeded"
    r = admin.post("/api/v1/network/import", json=_file())
    assert r.status_code == 200 and r.json()["saved"], r.text
    standards()


@pytest.fixture
def checked(ready, bring, tick, engineer):
    def _checked(*numbers):
        bring(*numbers)
        tick()
        return {t["number"]: t for t in engineer.get(T, params={"limit": 200}).json()["items"]}

    return _checked


def _report(client, ticket, number=1):
    r = client.get(f"{T}/{ticket['id']}/rules/{number}/validation")
    assert r.status_code == 200, r.text
    return r.json()


def _by_code(report):
    return {c["code"]: c for c in report["checks"]}


def test_a_rule_that_keeps_all_standards(checked, engineer):
    row = checked(ONE)[ONE]
    assert row["validation_state"] == "done"
    report = _report(engineer, row)
    checks = _by_code(report)
    assert checks["path"]["status"] == checks["inspection"]["status"] == checks["environments"]["status"] == "pass"
    assert [g["name"] for g in report["paths"][0]["gateways"]] == ["MUM-DC1-FW01 and MUM-DC1-FW02"]
    assert report["paths"][0]["source_place"]["subnet"] == "payments-app"
    assert all(c["observed"] for c in report["checks"])
    assert row["status"] == "validation_passed" and report["status"] == "warning"
    # The simulated policy allows this already, for one application.
    assert checks["policy"]["status"] == "warning" and "PAY-APP-TO-DB" in checks["policy"]["observed"]


def test_without_standards_and_map_nothing_passes(bring, tick, engineer):
    bring(ONE, TWO)
    tick()
    for row in engineer.get(T).json()["items"]:
        assert row["status"] == "pending_validation" and row["validation_counts"] == {"unverified": 1}
        report = _report(engineer, row)
        assert report["path_status"] == "unknown" and report["standards_version"] == 0
        codes = {c["code"] for c in report["checks"] if c["status"] == "unverified"}
        assert {"source", "destination", "path", "inspection", "environments", "ports", "duration"} <= codes


def test_every_rule_has_its_own_result(checked, engineer):
    """One good rule does not carry the others, and a failed one does not hide them."""
    good = snow_sim._line("10.10.40.15", destination_ip="10.10.41.15", technical_justification="Settlement needs it")
    lines = [good, good | {"destination_port": "23", "source_ip": "10.10.40.16"}, good | {"source_ip": "172.16.9.9"}]
    snow_sim.set_rows("RITM0099101", lines)
    row = checked("RITM0099101")["RITM0099101"]
    rules = engineer.get(f"{T}/{row['id']}/rules").json()
    assert [r["validation_status"] for r in rules] == ["pass", "fail", "unverified"], [
        _by_code(_report(engineer, row, n)) for n in (1, 2, 3)
    ]
    assert [r["path_status"] for r in rules] == ["complete", "complete", "unknown"]
    assert row["status"] == "validation_failed"
    assert row["validation_counts"] == {"pass": 1, "fail": 1, "unverified": 1}
    assert engineer.get(f"{T}/summary").json()["by_validation"] == {"pass": 1, "fail": 1, "unverified": 1}


def test_a_new_standard_changes_the_result_and_keeps_the_old_report(checked, engineer, standards, tick):
    row = checked(ONE)[ONE]
    standards(ports=[{"service": "tcp/1500-1600", "name": "Databases", "decision": "blocked"}])
    assert engineer.get(f"{T}/{row['id']}").json()["validation_state"] == "waiting"
    tick()
    row = engineer.get(f"{T}/{row['id']}").json()
    assert row["status"] == "validation_failed"
    report = _report(engineer, row)
    assert _by_code(report)["ports"]["status"] == "fail" and "Databases" in _by_code(report)["ports"]["observed"]
    assert report["standards_version"] == 2
    assert [(e["status"], e["standards_version"]) for e in report["earlier"]] == [("warning", 1)]
    assert [e["kind"] for e in row["events"]].count("validated") == 2


def test_the_same_result_is_confirmed_and_not_repeated(checked, engineer, work, db):
    row = checked(ONE)[ONE]
    before = _report(engineer, row)
    for _ in range(2):
        assert engineer.post(f"{T}/{row['id']}/validate").status_code == 202
        work()
    after = _report(engineer, row)
    assert after["earlier"] == [] and after["at"] == before["at"] and after["confirmed_at"] > before["confirmed_at"]
    assert len(db.scalars(select(RuleValidation)).all()) == 1


def test_a_change_in_the_network_leads_to_a_new_validation(checked, engineer, run, sim, tick, monkeypatch, admin):
    row = checked(ONE)[ONE]
    run(engineer, sim["panorama"])
    assert engineer.get(f"{T}/{row['id']}").json()["validation_state"] == "done"  # nothing changed
    interfaces, routes = network_data.NETWORKS["0079SIM00001"]
    less = [i for i in interfaces if i[2] != "10.10.41.1/24"]
    monkeypatch.setitem(network_data.CHANGED, "0079SIM00001", (less, routes))
    monkeypatch.setitem(network_data.CHANGED, "0079SIM00002", (less, routes))
    run(engineer, sim["panorama"])
    tick()
    row = engineer.get(f"{T}/{row['id']}").json()
    report = _report(engineer, row)
    assert report["path_status"] != "complete" and row["status"] != "validation_passed"
    # Without the networks, even less is known.
    for s in admin.get("/api/v1/network/segments").json():
        assert admin.delete(f"/api/v1/network/segments/{s['id']}").status_code == 204
    tick()
    assert _by_code(_report(engineer, row))["inspection"]["status"] == "unverified"


def test_a_changed_ticket_is_validated_again(checked, engineer, run, sim, tick):
    row = checked(ONE)[ONE]
    snow_sim.tickets({ONE: {"variables.destination_port": "23"}})
    run(engineer, sim["servicenow"])
    waiting = engineer.get(f"{T}/{row['id']}").json()
    assert waiting["status"] == "pending_validation"
    # The report about the old port must not stand beside the new one.
    assert engineer.get(f"{T}/{row['id']}/rules").json()[0]["validation_status"] is None
    assert _report(engineer, row) is None
    tick()
    assert engineer.get(f"{T}/{row['id']}").json()["status"] == "validation_failed"


def test_a_ticket_on_hold_keeps_its_place(checked, engineer, standards, tick):
    row = engineer.get(f"{T}/{checked(ONE)[ONE]['id']}").json()
    url = f"{T}/{row['id']}"
    engineer.post(f"{url}/hold", json={"reason": "Waiting"}, headers={"If-Match": str(row["revision"])})
    standards(other_ports="blocked")
    tick()
    row = engineer.get(url).json()
    assert row["status"] == "on_hold" and row["validation_counts"] == {"fail": 1}
    r = engineer.post(f"{url}/resume", headers={"If-Match": str(row["revision"])})
    assert r.json()["status"] == "validation_failed"


def test_work_past_the_validation_is_left_alone(checked, engineer, standards, tick, db):
    row = checked(ONE)[ONE]
    db.execute(update(Ticket).values(status="pending_network_approval"))
    db.commit()
    standards(other_ports="blocked")
    tick()
    again = engineer.get(f"{T}/{row['id']}").json()
    assert again["status"] == "pending_network_approval" and again["validation_counts"] == {"warning": 1}
    r = engineer.post(f"{T}/{row['id']}/validate")
    assert (r.status_code, r.json()["code"]) == (409, "wrong_status")


def test_results_last_a_day(checked, engineer, db):
    row = checked(ONE)[ONE]
    validation.mark_old(db)
    assert engineer.get(f"{T}/{row['id']}").json()["validation_state"] == "done"
    db.execute(update(Ticket).values(validated_at=utcnow() - timedelta(hours=25)))
    db.commit()
    validation.mark_old(db)
    assert engineer.get(f"{T}/{row['id']}").json()["validation_state"] == "waiting"


def test_one_broken_ticket_does_not_stop_the_others(ready, bring, tick, engineer, monkeypatch):
    real = validation._facts

    def broken(rule, ticket, *rest):
        if ticket.number == ONE:
            raise RuntimeError("unexpected")
        return real(rule, ticket, *rest)

    monkeypatch.setattr(validation, "_facts", broken)
    bring(ONE, TWO)
    tick()
    rows = {t["number"]: t for t in engineer.get(T).json()["items"]}
    assert rows[ONE]["validation_state"] == "failed" and rows[ONE]["status"] == "pending_validation"
    assert rows[TWO]["validation_state"] == "done"
    assert {i["type"]: i["status"] for i in engineer.get("/api/v1/integrations").json()}["servicenow"] == "connected"


def test_a_change_during_the_validation_wins(ready, bring, tick, engineer, monkeypatch, db):
    """The result of a run must not cover a change that the run has not seen."""
    real = validation._facts

    def late(*args):
        db.execute(update(Ticket).values(revision=Ticket.revision + 1, validation_wanted_at=utcnow()))
        db.commit()
        return real(*args)

    bring(ONE)
    monkeypatch.setattr(validation, "_facts", late)
    tick()
    row = engineer.get(T).json()["items"][0]
    assert row["validation_state"] == "waiting" and row["status"] == "pending_validation"
    assert db.scalars(select(RuleValidation)).all() == []
    monkeypatch.setattr(validation, "_facts", real)
    tick()
    assert engineer.get(T).json()["items"][0]["validation_state"] == "done"


def test_names_are_looked_up_only_when_allowed(checked, engineer, standards, tick, monkeypatch):
    asked = []
    monkeypatch.setattr(validation, "look_up", lambda n: asked.append(n) or ["10.10.41.15"])
    line = snow_sim._line(
        "10.10.40.15", destination_fqdn="db.example.com", technical_justification="Settlement needs it"
    )
    snow_sim.set_rows("RITM0099101", [line | {"destination_ip": ""}])
    row = checked("RITM0099101")["RITM0099101"]
    assert asked == [] and _by_code(_report(engineer, row))["names"]["status"] == "unverified"
    assert _by_code(_report(engineer, row))["path"]["status"] == "unverified"
    standards(resolve_names=True)
    tick()
    report = _report(engineer, row)
    assert asked == ["db.example.com"] and _by_code(report)["names"]["status"] == "pass"
    assert report["path_status"] == "complete"


def test_all_simulated_tickets_get_an_answer(checked, engineer, run, sim):
    run(engineer, sim["panos"])
    rows = checked(*(f"RITM{n:07d}" for n in range(99001, 99023)))
    assert {t["validation_state"] for t in rows.values()} == {"done"}

    def codes(n):
        return {k: c["status"] for k, c in _by_code(_report(engineer, rows[f"RITM{99000 + n:07d}"])).items()}

    assert codes(8)["breadth"] == "fail"  # any to any
    assert codes(10)["return"] == "warning"  # another firewall answers
    assert codes(10)["source_filter"] == "not_applicable" and codes(10)["destination_filter"] == "warning"
    assert codes(13)["path"] != "pass"  # a private address from the internet
    assert codes(14)["entry"] == "fail"
    assert codes(16)["inspection"] == "fail"  # goes around every firewall
    assert codes(1)["duplicates"] == "warning"  # the same as 19
    assert codes(20)["path"] == "pass"
    for t in rows.values():
        if t["status"] == "validation_passed":
            assert {"fail", "unverified"}.isdisjoint(t["validation_counts"]), t


def test_the_report_as_a_file(checked, engineer, as_user):
    row = checked(ONE)[ONE]
    r = engineer.get(f"{T}/{row['id']}/validation/export")
    lines = list(openpyxl.load_workbook(io.BytesIO(r.content)).active.values)
    assert len(lines) == 19 and lines[1][0] == f"{ONE}-1"
    assert as_user("viewer").get(f"{T}/{row['id']}/validation/export").status_code == 403


def test_a_limited_user_learns_nothing_about_other_firewalls(checked, engineer, as_user, db, run, sim, bring, tick):
    numbers = ["RITM0099007", "RITM0099009", "RITM0099010", "RITM0099011", "RITM0099019"]
    rows = checked(ONE, *numbers)
    branches = db.scalar(select(Scope.id).where(Scope.name == "Branches"))
    own = set(db.scalars(select(FirewallScope.firewall_id).where(FirewallScope.scope_id == branches)))
    others = [f for f in db.scalars(select(Firewall)).unique() if f.id not in own]
    assert others
    admin = as_user("platform-admin")
    group = {"name": "Branches", "group_id": "dev-group-branch-team", "scope_ids": [str(branches)]}
    assert admin.post("/api/v1/access/rules", json=group).status_code == 201
    reports = {n: _report(engineer, rows[n]) for n in numbers}
    assert admin.put("/api/v1/access", json={"limited": True}).status_code == 200
    user = as_user("branch-engineer")
    me = db.scalar(select(User.id).where(User.email.startswith("branch")))
    db.execute(update(Ticket).where(Ticket.number.in_(numbers)).values(added_by_id=me))
    db.commit()
    words = re.compile("|".join(re.escape(w) for f in others for w in (f.hostname, f.external_id) if w))
    names = re.compile(r"\b(PAY-|ERP-|WEB-IN|MAIL-IN|PARTNER-|DMZ-ALLOW|ADMIN-SSH|AZ-|AWS-|DC-ALLOW|SITE-|NAT-WEB)")
    limited = 0
    for n in numbers:
        full = json.dumps(reports[n])
        seen = _report(user, rows[n])
        answer = json.dumps(seen)
        assert words.search(full) and not words.search(answer), words.search(answer)
        assert not names.search(answer) and ONE not in answer
        assert [c["status"] for c in seen["checks"]] == [c["status"] for c in json.loads(full)["checks"]]
        zones = {g[k] for p in reports[n]["paths"] for g in p["gateways"] for k in ("entry_zone", "exit_zone")}
        shown = {g[k] for p in seen["paths"] for g in p["gateways"] for k in ("entry_zone", "exit_zone")} - {""}
        assert shown < zones and not any(f"{a} to {b}" in answer for a in zones - shown for b in zones - shown)
        limited += seen["limited"]
        book = openpyxl.load_workbook(io.BytesIO(user.get(f"{T}/{rows[n]['id']}/validation/export").content))
        assert not words.search(json.dumps(list(book.active.values), default=str))
    assert limited == len(numbers)
    assert user.get(f"{T}/{rows[ONE]['id']}/rules/1/validation").status_code == 404
    assert user.get("/api/v1/network/segments").status_code == 403
    assert (
        user.post(
            "/api/v1/network/path", json={"source": "10.10.40.15", "destination": "10.10.41.15", "service": "TCP/1521"}
        ).status_code
        == 403
    )
    assert user.post("/api/v1/network/import", json=_file()).status_code == 403
    assert not words.search(user.get("/api/v1/network/firewalls").text)


# -- the map


def test_a_file_with_mistakes_changes_nothing(admin, standards):
    book = openpyxl.load_workbook(io.BytesIO(EXAMPLE))
    book["Subnets"]["C3"] = "10.10.41.7/24"
    out = io.BytesIO()
    book.save(out)
    r = admin.post("/api/v1/network/import", json=_file(out.getvalue())).json()
    assert not r["saved"] and any("Subnets, row 3" in p for p in r["problems"])
    assert admin.get("/api/v1/network/segments").json() == []
    assert not admin.post("/api/v1/network/import", json=_file(save=False)).json()["saved"]
    assert admin.get("/api/v1/network/segments").json() == []


def test_live_and_dummy_networks_never_meet(admin, engineer, bring, tick, run, sim, standards):
    run(engineer, sim["panorama"])
    assert admin.post("/api/v1/network/import", json=_file(simulated=False)).json()["saved"]
    standards()
    row = bring("RITM0099015")["RITM0099015"]  # from a network that only the map knows
    tick()
    assert _report(engineer, row)["path_status"] == "unknown"
    body = {"source": "10.120.4.5", "destination": "10.10.41.17", "service": "TCP/5432"}
    assert engineer.post("/api/v1/network/path", json=body).json()[0]["status"] == "unknown"  # no live firewall
    admin.post("/api/v1/network/import", json=_file())
    assert len(admin.get("/api/v1/network/segments").json()) == 20
    found = engineer.post("/api/v1/network/path", json=body | {"data_origin": "simulated"}).json()
    assert found[0]["status"] == "complete"


def test_dummy_networks_are_refused_in_production(admin, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(type(get_settings()), "is_production", property(lambda _: True))
    assert admin.post("/api/v1/network/import", json=_file()).status_code == 422


def test_one_network(admin, ready, engineer):
    rows = {s["name"]: s for s in engineer.get("/api/v1/network/segments").json()}
    one = engineer.get(f"/api/v1/network/segments/{rows['vnet-datalake']['id']}").json()
    assert one["cloud"] == "azure" and len(one["subnets"]) == 2 and one["filters"]
    assert engineer.get("/api/v1/network/template").status_code == 200
    firewalls = {f["hostname"]: f for f in engineer.get("/api/v1/network/firewalls").json()}
    assert firewalls["MUM-DC1-FW01"]["routes"] and firewalls["MUM-DC1-FW01"]["error"] is None


@pytest.mark.parametrize("body", [
    {"source": "nowhere", "destination": "10.1.1.1", "service": "TCP/443"},
    {"source": "10.1.1.1, 10.1.1.2", "destination": "10.1.1.3", "service": "TCP/443"},
    {"source": "10.1.1.1", "destination": "10.1.1.3", "service": "web"},
])  # fmt: skip
def test_a_question_that_cannot_be_read(engineer, body):
    assert engineer.post("/api/v1/network/path", json=body).status_code == 422


def test_routes_that_cannot_be_read_do_not_break_the_synchronisation(ready, engineer, run, sim, simulator, bring, tick):
    good = {f["hostname"] for f in engineer.get("/api/v1/network/firewalls").json() if not f["error"]}
    simulator["fault"] = "routes"
    done = run(engineer, sim["panorama"])
    assert done["status"] == "succeeded" and done["result"]["routes_failed"] > 0
    broken = [f for f in engineer.get("/api/v1/network/firewalls").json() if f["error"] and f["hostname"] in good]
    assert broken and all(f["routes"] for f in broken)  # the last reading stays, with its date


# -- the standards


def test_who_may_set_the_standards(admin, as_user, engineer, standards):
    url, body = "/api/v1/network-standards", {"content": STANDARDS, "comment": "First version"}
    assert engineer.get(url).json()["version"] == 0
    assert engineer.put(url, json=body, headers={"If-Match": "0"}).status_code == 403
    stale = as_user("platform-admin", fresh=False).put(url, json=body, headers={"If-Match": "0"})
    assert stale.status_code == 403 and "mfa" in stale.json()["code"]
    assert admin.put(url, json=body).status_code == 428
    assert standards()["version"] == 1
    assert admin.put(url, json=body, headers={"If-Match": "0"}).status_code == 412
    assert standards()["version"] == 2
    assert [v["version"] for v in engineer.get(f"{url}/versions").json()] == [2, 1]
    entry = admin.get("/api/v1/audit-events", params={"limit": 20}).json()["items"]
    assert any(e["action"] == "standards.update" for e in entry)


def test_reports_and_standards_cannot_be_rewritten(checked, db):
    checked(ONE)
    for order in (
        "UPDATE rule_validations SET status = 'pass'", "UPDATE rule_validations SET results = '[]'",
        "DELETE FROM rule_validations", "UPDATE network_standards SET content = '{}'", "DELETE FROM network_standards",
    ):  # fmt: skip
        with pytest.raises(ProgrammingError, match="permission denied"):
            db.execute(text(order))
        db.rollback()


def test_every_rule_of_a_large_ticket_has_a_report(checked, db):
    """A hundred rules in one ticket, each with its own report."""
    checked("RITM0099102")
    rules = db.scalars(select(TicketRule).where(TicketRule.removed_at.is_(None))).all()
    assert len(rules) == len(db.scalars(select(RuleValidation)).all()) and all(r.validation_status for r in rules)
