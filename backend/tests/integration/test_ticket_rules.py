"""Tickets that hold a table of network rules."""

import io
import json

import openpyxl
import snow_sim
from sqlalchemy import select, text

from app.modules.tickets.infrastructure import Ticket, TicketRule

T = "/api/v1/tickets"

FOUR, HUNDRED, MESSY, ONE, TOO_MANY = (f"RITM{n:07d}" for n in range(99101, 99106))


def _rules(client, row):
    r = client.get(f"{T}/{row['id']}/rules")
    assert r.status_code == 200, r.text
    return r.json()


def _line(source, **more):
    return snow_sim._line(source, **more)


def test_four_rules_stay_with_their_ticket(engineer, bring):
    row = bring(FOUR)[FOUR]
    assert (row["rule_count"], row["rule_trouble"], row["missing"], row["problems"]) == (4, 0, [], [])
    rules = _rules(engineer, row)
    assert [(r["code"], r["sources"], r["fqdns"], r["services"]) for r in rules] == [
        (f"{FOUR}-1", ["10.167.8.0/23"], ["validator.w3.org"], ["tcp/443"]),
        (f"{FOUR}-2", ["10.167.8.0/23"], ["hyperexecute-downloads.lambdatest.com"], ["tcp/443"]),
        (f"{FOUR}-3", ["10.167.50.0/23"], ["validator.w3.org"], ["tcp/443"]),
        (f"{FOUR}-4", ["10.167.50.0/23"], ["hyperexecute-downloads.lambdatest.com"], ["tcp/443"]),
    ]
    assert all(r["entry"] == "complete" and r["related"] == [] and r["destination_unknown"] is True for r in rules)
    assert len(rules[0]["original"]) == 14 and rules[0]["row_reference"]


def test_a_hundred_rules(engineer, bring):
    row = bring(HUNDRED)[HUNDRED]
    rules = _rules(engineer, row)
    assert row["rule_count"] == 100 and [r["number"] for r in rules] == list(range(1, 101))
    assert len({r["sources"][0] for r in rules}) == 100 and all(r["entry"] == "complete" for r in rules)


def test_more_than_a_hundred_is_refused_and_said(engineer, bring):
    row = bring(TOO_MANY)[TOO_MANY]
    assert row["rule_count"] == 0 and row["problems"] == [
        "Network rules: the ticket has 101 rules, and the Hub handles at most 100"
    ]
    assert row["missing"] == []  # it is not the requester who forgot something


def test_a_ticket_without_a_table_is_one_rule(engineer, bring):
    rows = bring(ONE, "RITM0099009")
    assert _rules(engineer, rows[ONE])[0]["origin"] == "table"
    rules = _rules(engineer, rows["RITM0099009"])
    assert len(rules) == 1 and rules[0]["origin"] == "ticket"
    assert rules[0]["services"] == ["tcp/1433", "tcp/11000-11999"] and rules[0]["justification"]


def test_wrong_and_incomplete_rows(engineer, bring):
    row = bring(MESSY)[MESSY]
    r = {x["number"]: x for x in _rules(engineer, row)}
    assert row["missing"] == []  # the rule without a reason says so itself
    assert (row["rule_count"], row["rule_trouble"]) == (8, 3)
    assert (
        r[1]["fqdns"] == ["api.payments.example.com"] and r[1]["ssl_bypass"] is True and "/v2/pay" in r[1]["notes"][0]
    )
    assert r[4]["missing"] == ["Source IP"] and r[4]["source_unknown"] is True
    assert r[5]["entry"] == "invalid" and len(r[5]["problems"]) == 4
    assert r[6]["missing"] == ["Destination Port", "Protocol", "Technical Justification"]
    assert r[8]["sources"] == ["10.10.60.20-10.10.60.29"] and r[8]["services"] == ["icmp"] and r[8]["action"] == "Add"
    # The request itself stays exactly as it was written.
    assert {o["label"]: o["value"] for o in r[5]["original"]}["Destination IP"] == "10.10.41.5/24"
    kinds = {n: {(x["number"], x["kind"]) for x in v["related"]} for n, v in r.items()}
    assert kinds[1] == {(2, "covered"), (3, "duplicate"), (7, "covered")}
    assert kinds[7] == {(1, "covers"), (2, "covers"), (3, "covers"), (8, "covers")}
    assert kinds[5] == set()  # nobody can compare what is not clear


def test_the_same_rule_in_another_ticket(engineer, bring):
    rows = bring(ONE, "RITM0099001", "RITM0099019")
    assert _rules(engineer, rows[ONE])[0]["elsewhere"] == ["RITM0099001", "RITM0099019"]


def test_an_edited_table_keeps_the_numbers(engineer, bring, run, sim, db):
    row = bring(FOUR)[FOUR]
    before = {r["number"]: r["id"] for r in _rules(engineer, row)}
    lines = [line for _, line in snow_sim.ROWS[FOUR][1]]
    # One line changed, one removed, one added. ServiceNow gives every line a new reference.
    snow_sim.set_rows(FOUR, [lines[0], lines[1] | {"destination_port": "8443"}, lines[3], _line("10.0.0.1", destination_ip="10.0.0.2")])  # fmt: skip
    assert run(engineer, sim["servicenow"])["result"]["changed"] == 1
    after = _rules(engineer, row)
    assert [r["number"] for r in after] == [1, 4, 5, 6]
    assert after[0]["id"] == before[1] and after[1]["id"] == before[4]
    event = engineer.get(f"{T}/{row['id']}").json()["events"][0]
    assert {c["field"]: c["after"] for c in event["changes"]} == {
        "Rule 5": "10.167.8.0/23 to hyperexecute-downloads.lambdatest.com, tcp/8443",
        "Rule 6": "10.0.0.1 to 10.0.0.2, tcp/443",
        "Rule 2": "No longer requested", "Rule 3": "No longer requested",
    }  # fmt: skip
    # Nothing changed: nothing is written.
    count = len(engineer.get(f"{T}/{row['id']}").json()["events"])
    snow_sim.set_rows(FOUR, [line for _, line in snow_sim.ROWS[FOUR][1]])
    run(engineer, sim["servicenow"])
    assert len(engineer.get(f"{T}/{row['id']}").json()["events"]) == count
    # The old lines come back with their old numbers.
    snow_sim.set_rows(FOUR, lines)
    run(engineer, sim["servicenow"])
    assert {r["number"]: r["id"] for r in _rules(engineer, row)} == before
    assert len(db.scalars(select(TicketRule)).all()) == 6


def test_a_changed_cell_in_the_same_row_is_the_same_rule(engineer, bring, run, sim):
    row = bring(ONE)[ONE]
    before = _rules(engineer, row)[0]
    snow_sim.ROWS[ONE][1][0][1]["destination_port"] = "1522"
    run(engineer, sim["servicenow"])
    after = _rules(engineer, row)[0]
    assert after["id"] == before["id"] and after["services"] == ["tcp/1522"]


def test_a_table_that_cannot_be_read_does_not_erase_the_rules(engineer, bring, run, sim):
    row = bring(FOUR)[FOUR]
    snow_sim.fault({"fault": "tables"})
    assert run(engineer, sim["servicenow"])["status"] == "succeeded"
    t = engineer.get(f"{T}/{row['id']}").json()
    assert "may not read the tables" in t["problems"][0] and t["rule_count"] == 4 and len(_rules(engineer, row)) == 4
    snow_sim.fault({"fault": "none"})
    run(engineer, sim["servicenow"])
    assert engineer.get(f"{T}/{row['id']}").json()["problems"] == []


def test_the_table_and_its_questions_can_be_set(engineer, bring, as_user, run, sim):
    row = bring(FOUR)[FOUR]
    admin = as_user("platform-admin")
    path = f"/api/v1/ticket-fields/{sim['servicenow']}"
    m = admin.get(path).json()
    assert m["rule_table"] == "" and len(m["rule_fields"]) == 14
    fields = {f["code"]: f["source"] for f in m["fields"]}

    def save(version, **rules):
        r = admin.put(path, json={"fields": fields, "rules": rules}, headers={"If-Match": f'"{version}"'})
        assert r.status_code == 200, r.text
        run(engineer, sim["servicenow"])

    save(0, table="network_access", justification="source_system")
    assert _rules(engineer, row)[0]["justification"] == "AWS"
    # Without the rules in the request they stay as they are.
    admin.put(path, json={"fields": fields}, headers={"If-Match": '"1"'})
    assert admin.get(path).json()["rule_table"] == "network_access"
    save(2, table="another_table")
    t = engineer.get(f"{T}/{row['id']}").json()
    assert t["rule_count"] == 0 and "Source IP or CIDR" in t["missing"]
    bad = {"fields": fields, "rules": {"table": "a^b"}}
    assert admin.put(path, json=bad, headers={"If-Match": '"3"'}).status_code == 422


def test_two_tables_of_rules_are_not_mixed(engineer, bring, run, sim):
    row = bring(FOUR)[FOUR]
    snow_sim.fault({"fault": "two"})
    run(engineer, sim["servicenow"])
    t = engineer.get(f"{T}/{row['id']}").json()
    assert "more than one table of rules (network_access, second_table)" in t["problems"][0] and t["rule_count"] == 4


def test_find_count_and_export(engineer, bring, as_user):
    rows = bring(FOUR, HUNDRED, MESSY, "RITM0099001")
    s = engineer.get(f"{T}/summary").json()
    assert (s["rules"], s["rule_trouble"], s["attention"]) == (113, 3, 1)
    found = engineer.get(T, params={"q": "lambdatest"}).json()["items"]
    assert [t["number"] for t in found] == [FOUR]
    r = engineer.get(f"{T}/{rows[MESSY]['id']}/rules/export")
    sheet = list(openpyxl.load_workbook(io.BytesIO(r.content)).active.iter_rows(values_only=True))
    head = dict(zip(sheet[0], sheet[1], strict=True))
    assert len(sheet) == 9 and head["Rule ID"] == f"{MESSY}-1" and head["SSL Bypass"] == "Yes"
    assert "same traffic as rule 3" in head["Other rules in this RITM"] and "Data" in head
    csv = engineer.get(f"{T}/{rows[MESSY]['id']}/rules/export", params={"format": "csv"})
    assert csv.text.count(MESSY) >= 8
    assert as_user("viewer").get(f"{T}/{rows[FOUR]['id']}/rules/export").status_code == 403
    assert as_user("viewer").get(f"{T}/{rows[FOUR]['id']}/rules").status_code == 200


def test_rules_of_others_stay_hidden(engineer, bring, as_user, run, sim, work, db):
    run(engineer, sim["panorama"])
    rows = bring(ONE, FOUR)
    from app.modules.firewalls.infrastructure import Scope

    admin = as_user("platform-admin")
    scope = str(db.scalar(select(Scope.id).where(Scope.name == "Branches")))
    admin.post("/api/v1/access/rules", json={"name": "B", "group_id": "dev-group-branch-team", "scope_ids": [scope]})
    assert admin.put("/api/v1/access", json={"limited": True}).status_code == 200
    branch = as_user("branch-engineer")
    assert branch.get(f"{T}/{rows[FOUR]['id']}/rules").status_code == 404
    assert branch.get(f"{T}/{rows[FOUR]['id']}/rules/export").status_code == 404
    branch.post(f"{T}/import", json={"numbers": ["RITM0099001"]})
    work()
    mine = branch.get(T).json()["items"][0]
    shown = _rules(branch, mine)
    assert (
        len(shown) == 1
        and shown[0]["elsewhere"] == []
        and FOUR not in json.dumps(shown)
        and ONE not in json.dumps(shown)
    )


def test_tickets_from_before_the_update_get_their_rules(engineer, bring, tick, owner_engine, db):
    row = bring("RITM0099001")["RITM0099001"]
    with owner_engine.begin() as c:
        c.execute(text("DELETE FROM ticket_rules"))
        c.execute(text("UPDATE tickets SET rule_count = 0, fetch_state = 'waiting'"))
    tick()
    t = engineer.get(f"{T}/{row['id']}").json()
    assert t["rule_count"] == 1 and [e["kind"] for e in t["events"]] == ["retrieved", "imported"]
    assert db.scalar(select(Ticket.fetch_state)) == "ok"
