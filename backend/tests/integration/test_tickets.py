"""ServiceNow tickets, from the import to the work note."""

import base64
import io

import openpyxl
import pytest
import snow_sim
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app import worker
from app.core.db import get_sessionmaker
from app.modules.integrations.infrastructure import CredentialReference, Integration
from app.modules.jobs import application as jobs
from app.modules.jobs.infrastructure import SyncJob
from app.modules.notifications.infrastructure import Notification
from app.modules.tickets.infrastructure import Ticket, TicketComment

T = "/api/v1/tickets"
ALL = [f"RITM{99001 + i:07d}" for i in range(22)]


@pytest.fixture
def work(queued):
    """Do what the worker would do now."""

    def _work():
        while queued:
            with get_sessionmaker()() as db:
                jobs.run(db, queued.pop(0))

    return _work


@pytest.fixture
def tick(queued, work, monkeypatch):
    """One minute passes: the schedule starts what waits."""
    monkeypatch.setattr(worker, "enqueue", queued.append)

    def _tick():
        worker.tickets_due()
        work()

    return _tick


@pytest.fixture
def engineer(as_user, sim):
    return as_user("firewall-engineer")


@pytest.fixture
def bring(engineer, work):
    def _bring(*numbers, client=None):
        r = (client or engineer).post(f"{T}/import", json={"numbers": list(numbers or ALL[:1])})
        assert r.status_code == 202, r.text
        work()
        rows = engineer.get(T, params={"limit": 200}).json()["items"]
        return {t["number"]: t for t in rows}

    return _bring


def _one(client, row):
    r = client.get(f"{T}/{row['id']}")
    assert r.status_code == 200, r.text
    return r.json()


# -- one and many


def test_one_ticket_arrives_with_every_field(engineer, bring):
    row = bring("ritm0099004")["RITM0099004"]
    t = _one(engineer, row)
    assert (t["status"], t["servicenow_state"], t["data_origin"]) == (
        "details_retrieved",
        "Work in Progress",
        "simulated",
    )
    assert t["requested_by"] == "Rohan Kulkarni" and t["requested_by_email"] == "rohan.kulkarni@example.com"
    assert t["request_number"] == "REQ0088002" and t["assignment_group"] == "Network Security"
    assert (t["sources"], t["destinations"], t["protocol"], t["ports"]) == (
        ["10.20.40.11"],
        ["203.0.113.25"],
        "TCP",
        "22",
    )
    assert (t["source_network"], t["destination_network"]) == ("Pune ERP", "Vendor")
    assert (t["environment"], t["start_on"], t["end_on"], t["criticality"]) == (
        "production",
        "2027-01-05",
        "2027-01-31",
        "Medium",
    )
    assert t["additional_requirements"] and t["business_justification"] and t["last_read_at"]
    assert (t["missing"], t["problems"]) == ([], [])
    assert {o["source"]: o["value"] for o in t["original"]}["variables.destination_port"] == "22"
    assert [e["kind"] for e in t["events"]] == ["retrieved", "imported"]


def test_all_tickets_in_one_go(engineer, bring):
    rows = bring(*ALL)
    assert list(rows) == ALL  # in the order they were given
    assert len(rows) == 22 and all(r["status"] == "details_retrieved" for r in rows.values())
    # A test ticket with gaps shows them. Nothing is filled in.
    assert rows["RITM0099006"]["missing"] == ["Business justification"]
    assert "soon" in rows["RITM0099020"]["problems"][0]
    assert rows["RITM0099021"]["environment"] is None and rows["RITM0099021"]["missing"] == ["Environment"]
    assert rows["RITM0099012"]["missing"] == []  # ICMP has no port
    attention = engineer.get(T, params={"view": "attention", "limit": 200}).json()["items"]
    assert {t["number"] for t in attention} == {"RITM0099006", "RITM0099020", "RITM0099021"}
    s = engineer.get(f"{T}/summary").json()
    assert (s["total"], s["waiting"], s["attention"], s["by_status"]) == (22, 0, 3, {"details_retrieved": 22})


def test_more_than_one_group_of_numbers(engineer, bring):
    made_up = [f"RITM{70000 + i:07d}" for i in range(70)]
    rows = bring(*ALL, *made_up)
    assert len(rows) == 92
    assert {rows[n]["fetch_state"] for n in ALL} == {"ok"} and {rows[n]["fetch_state"] for n in made_up} == {
        "not_found"
    }


def test_importing_again_changes_nothing(engineer, bring, queued):
    before = bring(ALL[0])[ALL[0]]
    r = engineer.post(f"{T}/import", json={"numbers": [ALL[0], ALL[0], "nonsense"]}).json()
    assert r == {"added": [], "known": [ALL[0]], "repeated": [ALL[0]], "invalid": ["nonsense"]}
    assert not queued and _one(engineer, before)["revision"] == 2


@pytest.mark.parametrize("numbers", [[], ["nonsense"], [f"RITM{i:07d}" for i in range(501)], ["x" * 101]])
def test_an_import_that_makes_no_sense(engineer, numbers):
    assert engineer.post(f"{T}/import", json={"numbers": numbers}).status_code == 422


def test_an_import_while_the_job_is_running_is_picked_up(engineer, bring, queued, work, tick):
    engineer.post(f"{T}/import", json={"numbers": [ALL[0]]})
    r = engineer.post(f"{T}/import", json={"numbers": [ALL[1]]})  # the first job still waits
    assert r.status_code == 202 and len(queued) == 1
    work()
    with get_sessionmaker()() as db:
        assert set(db.scalars(select(Ticket.fetch_state))) == {"ok"}
    # Added after the job looked, before it ended: the schedule starts another.
    with get_sessionmaker()() as db:
        db.execute(text("UPDATE tickets SET fetch_state = 'waiting' WHERE number = :n"), {"n": ALL[0]})
        db.commit()
    tick()
    assert engineer.get(f"{T}/summary").json()["waiting"] == 0


# -- files


def _file(client, name, content):
    return client.post(f"{T}/read-file", json={"name": name, "content": base64.b64encode(content).decode()})


def test_an_excel_file(engineer, bring):
    book = openpyxl.Workbook()
    for row in (["Owner", "RITM"], ["A", ALL[0]], ["B", ALL[1]], ["C", ALL[1]], ["D", "RITM-X"]):
        book.active.append(row)
    out = io.BytesIO()
    book.save(out)
    r = _file(engineer, "week 1.xlsx", out.getvalue()).json()
    assert r == {"where": "Column “RITM”", "numbers": ALL[:2], "repeated": [ALL[1]], "invalid": ["RITM-X"]}
    assert engineer.get(f"{T}/summary").json()["total"] == 0  # looking imports nothing
    engineer.post(f"{T}/import", json={"numbers": r["numbers"], "file_name": "week 1.xlsx"})
    t = _one(engineer, engineer.get(T).json()["items"][0])
    assert t["events"][-1]["detail"] == "From the file week 1.xlsx"


def test_a_csv_file_and_a_broken_one(engineer):
    assert _file(engineer, "a.csv", b"RITM\nRITM0099001\n").json()["numbers"] == ["RITM0099001"]
    assert _file(engineer, "a.xlsx", b"PK\x03\x04nothing").status_code == 422
    assert engineer.post(f"{T}/read-file", json={"name": "a", "content": "%%%"}).status_code == 422


# -- keeping up to date


def _sync(run, engineer, sim):
    return run(engineer, sim["servicenow"])


def test_a_change_in_servicenow_is_noticed_and_kept(engineer, bring, run, sim):
    row = bring()[ALL[0]]
    snow_sim.tickets({ALL[0]: {"variables.destination_port": "1522", "state": "Closed Complete"}})
    job = _sync(run, engineer, sim)
    assert job["status"] == "succeeded" and job["result"] == {"tickets": 1, "changed": 1, "not_found": 0}
    t = _one(engineer, row)
    assert t["ports"] == "1522" and t["servicenow_state"] == "Closed Complete"
    # The state in ServiceNow does not move the work in the Hub.
    assert t["status"] == "details_retrieved"
    assert t["events"][0]["kind"] == "changed"
    assert {c["field"]: (c["before"], c["after"]) for c in t["events"][0]["changes"]} == {
        "Destination port": ("1521", "1522"), "Ticket status": ("Open", "Closed Complete"),
    }  # fmt: skip
    _sync(run, engineer, sim)
    assert len(_one(engineer, row)["events"]) == len(t["events"])  # nothing new, no new line


def test_a_ticket_that_disappears_keeps_its_last_details(engineer, bring, run, sim):
    row = bring()[ALL[0]]
    snow_sim.tickets({ALL[0]: None})
    _sync(run, engineer, sim)
    _sync(run, engineer, sim)
    t = _one(engineer, row)
    assert t["fetch_state"] == "not_found" and t["application"] == "Payments"
    assert [e["kind"] for e in t["events"]] == ["not_found", "retrieved", "imported"]
    snow_sim.reset()
    _sync(run, engineer, sim)
    assert _one(engineer, row)["fetch_state"] == "ok"


def test_finished_work_is_no_longer_read(engineer, bring, run, sim, owner_engine):
    bring()
    with owner_engine.begin() as c:
        c.execute(text("UPDATE tickets SET status = 'rolled_back'"))
    assert _sync(run, engineer, sim)["result"]["tickets"] == 0


def test_a_sync_without_tickets_still_proves_the_connection(engineer, run, sim):
    assert _sync(run, engineer, sim)["status"] == "succeeded"
    c = engineer.get(f"{T}/connections").json()[0]
    assert (c["status"], c["name"]) == ("connected", "Simulated ServiceNow") and c["last_synced_at"]


def test_connection_test(engineer, run, sim):
    assert run(engineer, sim["servicenow"], "test")["result"] == {"system": "Requested items can be read"}
    snow_sim.fault({"fault": "html"})
    job = run(engineer, sim["servicenow"], "test")
    assert job["status"] == "failed" and "does not come from the ServiceNow API" in job["error"]


def test_one_refresh_by_hand(engineer, bring, work):
    row = bring()[ALL[0]]
    snow_sim.tickets({ALL[0]: {"variables.protocol": "UDP"}})
    assert engineer.post(f"{T}/{row['id']}/refresh").json()["fetch_state"] == "waiting"
    work()
    assert _one(engineer, row)["protocol"] == "UDP"


# -- when ServiceNow does not play along


def test_a_refused_account_is_tried_once(engineer, bring, tick, db):
    snow_sim.fault({"fault": "auth"})
    row = bring()[ALL[0]]
    assert row["fetch_state"] == "failed" and row["fetch_error"] == "ServiceNow refused the account."
    assert row["status"] == "imported"
    count = len(db.scalars(select(SyncJob)).all())
    tick()
    db.expire_all()
    assert len(db.scalars(select(SyncJob)).all()) == count
    assert engineer.get(f"{T}/connections").json()[0]["status"] == "error"


def test_a_busy_servicenow_is_tried_again_and_then_given_up(engineer, bring, tick):
    snow_sim.fault({"fault": "busy"})
    row = bring()[ALL[0]]
    assert row["fetch_state"] == "waiting" and "limits the number" in row["fetch_error"]
    tick()
    snow_sim.fault({"fault": "none"})
    tick()
    assert _one(engineer, row)["fetch_state"] == "ok"
    snow_sim.fault({"fault": "busy"})
    other = bring(ALL[1])[ALL[1]]
    for _ in range(6):
        tick()
    assert _one(engineer, other)["fetch_state"] == "failed"


def test_an_answer_the_account_may_not_see_is_reported(engineer, bring):
    snow_sim.fault({"fault": "fields"})
    row = bring()[ALL[0]]
    assert row["sources"] == [] and "Source IP or CIDR" in row["missing"] and "did not return" in row["problems"][0]


# -- removing and pausing


def test_only_a_number_that_was_never_read_can_be_removed(engineer, bring, owner_engine, db):
    rows = bring(ALL[0], "RITM0000001")
    assert engineer.delete(f"{T}/{rows['RITM0000001']['id']}").status_code == 204
    r = engineer.delete(f"{T}/{rows[ALL[0]]['id']}")
    assert r.status_code == 409 and r.json()["code"] == "keeps_history"
    with pytest.raises(DBAPIError, match="is kept"):  # and the database agrees
        db.execute(text("DELETE FROM tickets"))
    db.rollback()
    with pytest.raises(DBAPIError, match="permission denied"):
        db.execute(text("UPDATE ticket_events SET detail = 'x'"))


def test_hold_and_continue(engineer, bring, as_user):
    row = bring()[ALL[0]]
    path = f"{T}/{row['id']}"
    v = _one(engineer, row)["revision"]
    assert engineer.post(f"{path}/hold", json={"reason": "Waiting for the owner"}).status_code == 428
    t = engineer.post(f"{path}/hold", json={"reason": "Waiting for the owner"}, headers={"If-Match": f'"{v}"'}).json()
    assert (t["status"], t["hold_reason"], t["can_hold"]) == ("on_hold", "Waiting for the owner", False)
    assert engineer.post(f"{path}/hold", json={"reason": "Again"}, headers={"If-Match": f'"{v}"'}).status_code == 412
    again = {"If-Match": f'"{t["revision"]}"'}
    assert engineer.post(f"{path}/hold", json={"reason": "Again"}, headers=again).status_code == 409
    t = engineer.post(f"{path}/resume", headers=again).json()
    assert t["status"] == "details_retrieved" and [e["kind"] for e in t["events"]][:2] == ["resume", "hold"]


def test_details_that_arrive_during_a_hold(engineer, work):
    engineer.post(f"{T}/import", json={"numbers": ALL[:1]})
    row = engineer.get(T).json()["items"][0]
    engineer.post(f"{T}/{row['id']}/hold", json={"reason": "Not yet"}, headers={"If-Match": '"1"'})
    work()
    t = _one(engineer, row)
    assert t["status"] == "on_hold" and t["application"] == "Payments"
    t = engineer.post(f"{T}/{row['id']}/resume", headers={"If-Match": f'"{t["revision"]}"'}).json()
    assert t["status"] == "details_retrieved"


# -- work notes


def _notes(number):
    return snow_sim.TICKETS[number]["work_notes"]["value"]


def _write(client, row, body="Checked the route"):
    return client.post(f"{T}/{row['id']}/comments", json={"body": body})


def test_a_work_note_arrives_and_nothing_else_changes(engineer, bring, work):
    row = bring()[ALL[0]]
    before = {k: v for k, v in snow_sim.TICKETS[ALL[0]].items() if k != "work_notes"}
    assert _write(engineer, row).json()["comments"][0]["state"] == "waiting"
    work()
    t = _one(engineer, row)
    note = t["comments"][0]
    assert note["state"] == "sent" and t["events"][0]["kind"] == "note_sent"
    assert "Checked the route" in _notes(ALL[0]) and note["reference"] in _notes(ALL[0])
    assert note["author"] in _notes(ALL[0])
    assert {k: v for k, v in snow_sim.TICKETS[ALL[0]].items() if k != "work_notes"} == before


def test_a_lost_answer_does_not_write_the_note_twice(engineer, bring, work, tick):
    row = bring()[ALL[0]]
    snow_sim.fault({"fault": "lost"})
    _write(engineer, row)
    work()
    assert _one(engineer, row)["comments"][0]["state"] == "waiting" and _notes(ALL[0]).count("Checked") == 1
    tick()  # still broken, but the note is found
    assert _one(engineer, row)["comments"][0]["state"] == "sent" and _notes(ALL[0]).count("Checked") == 1
    # Reading tickets never stopped working, so the connection does not turn red.
    assert engineer.get(f"{T}/connections").json()[0]["status"] == "connected"


def test_a_note_nobody_can_check_is_not_called_sent(engineer, bring, work, tick, db):
    row = bring()[ALL[0]]
    snow_sim.fault({"fault": "lost"})
    _write(engineer, row)
    work()
    snow_sim.fault({"fault": "notes"})
    tick()
    note = _one(engineer, row)["comments"][0]
    assert note["state"] == "uncertain" and "Look in ServiceNow" in note["error"]
    assert f"Work note not confirmed: {ALL[0]}" in set(db.scalars(select(Notification.title)))
    assert engineer.post(f"{T}/{row['id']}/comments/{note['id']}/retry").status_code == 409


def test_a_refused_note_fails_and_can_be_sent_again(engineer, bring, work, tick):
    row = bring()[ALL[0]]
    snow_sim.fault({"fault": "auth"})
    _write(engineer, row)
    work()
    note = _one(engineer, row)["comments"][0]
    assert note["state"] == "failed" and _notes(ALL[0]) == ""
    tick()
    snow_sim.fault({"fault": "none"})
    path = f"{T}/{row['id']}/comments/{note['id']}/retry"
    assert engineer.post(path).status_code == 202
    work()
    assert _one(engineer, row)["comments"][0]["state"] == "sent" and _notes(ALL[0]).count("Checked") == 1


def test_no_note_before_the_ticket_was_found(engineer, bring):
    row = bring("RITM0000001")["RITM0000001"]
    assert _write(engineer, row).json()["code"] == "not_read"


# -- a real ServiceNow


SNOW = {"name": "Company ServiceNow", "type": "servicenow", "base_url": "https://company.service-now.com"}
KEY = {"vault_name": "hub-vault", "secret_name": "snow", "account_name": "hub.reader"}


def test_connecting_a_real_one(as_user, engineer, db):
    admin = as_user("platform-admin")
    no_name = SNOW | {"credential": {k: v for k, v in KEY.items() if k != "account_name"}}
    assert "user name or client id" in admin.post("/api/v1/integrations", json=no_name).json()["detail"]
    r = admin.post("/api/v1/integrations", json=SNOW | {"credential": KEY, "sign_in": "basic"})
    assert r.status_code == 201 and (r.json()["sign_in"], r.json()["data_origin"]) == ("basic", "live")
    assert r.json()["credentials"][0]["account_name"] == "hub.reader"
    # Two are connected now, so the person has to choose.
    assert "Choose one" in engineer.post(f"{T}/import", json={"numbers": ALL[:1]}).json()["detail"]
    mine = {"numbers": ALL[:1], "integration_id": r.json()["id"]}
    assert engineer.post(f"{T}/import", json=mine).status_code == 202
    t = engineer.get(T, params={"integration": r.json()["id"]}).json()["items"][0]
    assert t["data_origin"] == "live"


def test_a_real_one_is_read_only_until_an_account_for_notes_exists(as_user, engineer, db, sim):
    live = Integration(name="Live", type="servicenow", base_url="https://x.service-now.com", status="connected")
    live.credentials.append(
        CredentialReference(purpose="read", vault_name="v-a-ult", secret_name="s", account_name="a")
    )
    db.add(live)
    db.flush()
    from app.modules.identity.infrastructure import User

    me = db.scalar(select(User.id).where(User.email == "firewall-engineer@dev.example"))
    t = Ticket(integration_id=live.id, number=ALL[0], data_origin="live", added_by_id=me, sys_id="0" * 32)
    db.add(t)
    db.commit()
    assert engineer.get(f"{T}/{t.id}").json()["notes_blocked"].endswith("reading only.")
    assert engineer.post(f"{T}/{t.id}/comments", json={"body": "Hello"}).json()["code"] == "read_only"
    assert not db.scalar(select(TicketComment.id))


def test_a_connection_with_tickets_stays(as_user, bring, sim):
    bring()
    r = as_user("platform-admin").delete(f"/api/v1/integrations/{sim['servicenow']}")
    assert r.status_code == 409 and r.json()["code"] == "has_changes"


# -- where the fields are


def test_changing_where_a_field_is_found(as_user, engineer, bring, sim, run):
    row = bring()[ALL[0]]
    admin = as_user("platform-admin")
    path = f"/api/v1/ticket-fields/{sim['servicenow']}"
    m = admin.get(path).json()
    sources = {f["code"]: f["source"] for f in m["fields"]}
    assert m["version"] == 0 and sources["sources"] == "variables.source_ip"
    changed = {"fields": sources | {"criticality": "", "source_network": "short_description"}}
    assert admin.put(path, json=changed, headers={"If-Match": '"0"'}).json()["version"] == 1
    assert admin.put(path, json=changed, headers={"If-Match": '"0"'}).status_code == 412
    bad = {"fields": sources | {"criticality": "state^ORactive=true"}}
    assert admin.put(path, json=bad, headers={"If-Match": '"1"'}).status_code == 422
    _sync(run, engineer, sim)
    t = _one(engineer, row)
    assert t["source_network"] == "Network access for Payments" and t["criticality"] == ""
    assert admin.get(f"/api/v1/ticket-fields/{sim['panorama']}").status_code == 404


def test_field_changes_need_a_fresh_mfa_check(as_user, sim):
    r = as_user("platform-admin", fresh=False).put(
        f"/api/v1/ticket-fields/{sim['servicenow']}", json={"fields": {}}, headers={"If-Match": '"0"'}
    )
    assert r.json()["code"] == "mfa_required"


# -- finding, exporting, who may what


def test_search_filters_and_export(engineer, bring, as_user):
    bring(*ALL)
    numbers = lambda **p: {t["number"] for t in engineer.get(T, params=p | {"limit": 200}).json()["items"]}  # noqa: E731
    assert numbers(q="10.121.4") == {"RITM0099016"} and numbers(environment="uat") == {"RITM0099016"}
    assert numbers(q="%") == set() and numbers(status="on_hold") == set()
    assert len(numbers(view="mine")) == 22
    page = engineer.get(T, params={"limit": 10}).json()
    assert len(engineer.get(T, params={"limit": 10, "cursor": page["next_cursor"]}).json()["items"]) == 10
    hit = engineer.get("/api/v1/search", params={"q": "RITM0099016"}).json()["hits"][0]
    assert hit["kind"] == "ticket" and hit["subtitle"] == "Mobile Backend, Details Retrieved"
    r = engineer.get(f"{T}/export", params={"q": "Payments"})
    rows = list(openpyxl.load_workbook(io.BytesIO(r.content)).active.iter_rows(values_only=True))
    assert len(rows) == 4 and rows[1][-1] == "simulated"
    assert as_user("viewer").get(f"{T}/export").status_code == 403


def test_who_may_what(bring, as_user):
    row = bring()[ALL[0]]
    for user in ("viewer", "auditor", "platform-admin", "security-analyst", "change-approver"):
        c = as_user(user)
        assert c.get(f"{T}/{row['id']}").status_code == 200
        assert c.post(f"{T}/import", json={"numbers": ALL[:1]}).status_code == 403
        assert _write(c, row).status_code == (202 if user in ("security-analyst", "change-approver") else 403)


def test_rules_and_changes_that_name_the_ticket(engineer, bring, run, sim, owner_engine):
    row = bring()[ALL[0]]
    run(engineer, sim["panorama"])
    with owner_engine.begin() as c:
        c.execute(text("UPDATE policy_rules SET description = 'For ritm0099001' WHERE name = 'PAY-DR-REPLICATION'"))
    assert {r["name"] for r in _one(engineer, row)["rules"]} == {"PAY-DR-REPLICATION"}


def test_a_person_limited_to_a_device_group_sees_only_own_tickets(bring, engineer, as_user, run, sim, work):
    run(engineer, sim["panorama"])
    rows = bring(*ALL[:3])
    admin = as_user("platform-admin")
    from app.modules.firewalls.infrastructure import Scope

    with get_sessionmaker()() as db:
        scope = str(db.scalar(select(Scope.id).where(Scope.name == "Branches")))
    rule = {"name": "Branch", "group_id": "dev-group-branch-team", "scope_ids": [scope]}
    assert admin.post("/api/v1/access/rules", json=rule).status_code == 201
    assert admin.put("/api/v1/access", json={"limited": True}).status_code == 200
    branch = as_user("branch-engineer")
    assert branch.get(T).json()["items"] == [] and branch.get(f"{T}/summary").json()["total"] == 0
    path = f"{T}/{rows[ALL[0]]['id']}"
    assert branch.get(path).status_code == 404 and branch.post(f"{path}/refresh").status_code == 404
    assert branch.post(f"{path}/comments", json={"body": "Hello"}).status_code == 404
    assert branch.get("/api/v1/search", params={"q": ALL[0]}).json()["hits"] == []
    r = branch.post(f"{T}/import", json={"numbers": [ALL[0], ALL[3]]}).json()
    assert (r["added"], r["known"]) == ([ALL[3]], [ALL[0]])
    work()
    mine = branch.get(T).json()["items"]
    assert [t["number"] for t in mine] == [ALL[3]] and mine[0]["fetch_state"] == "ok"
    assert branch.get(f"{T}/{mine[0]['id']}").json()["events"]


def test_actions_are_in_the_audit_log(bring, engineer, as_user, work):
    row = bring()[ALL[0]]
    _write(engineer, row)
    auditor = as_user("auditor")
    found = {
        e["action"]
        for e in auditor.get("/api/v1/audit-events", params={"action": "ticket.", "limit": 50}).json()["items"]
    }
    assert found == {"ticket.import", "ticket.comment"}
