"""Change requests from the form to the firewall. The acceptance criteria are the tests that try to get around them."""

import io
import itertools
import subprocess
import sys
from datetime import timedelta

import openpyxl
import panos_sim
import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError

from app.core.config import get_settings
from app.core.db import get_sessionmaker, utcnow
from app.modules.changes import application as changes
from app.modules.changes import deployment
from app.modules.changes.infrastructure import ChangeDeployment, ChangeRequest, ChangeStage
from app.modules.firewalls.infrastructure import Scope
from app.modules.jobs import application as jobs
from app.modules.policies.infrastructure import PolicyRule

C = "/api/v1/changes"
TEAMS = {"security": "dev-group-security-team", "network": "dev-group-network-team",
    "change_management": "dev-group-change-team"}  # fmt: skip
STAGE_USERS = {"application_owner": "app-owner", "security": "security-approver", "network": "network-approver",
    "change_management": "change-manager"}  # fmt: skip


def when(hours=1):
    return (utcnow() + timedelta(hours=hours)).isoformat()


@pytest.fixture
def people(as_user):
    """Signed-in users, by name, made when first needed."""
    known = {}

    def _get(name):
        if name not in known:
            known[name] = as_user(name)
        return known[name]

    return _get


@pytest.fixture
def world(people, sim, run, db):
    """Panorama is synchronised, each stage has its team, and one application has an owner."""
    engineer, admin = people("firewall-engineer"), people("platform-admin")
    for user in ("app-owner", *STAGE_USERS.values(), "firewall-engineer-2"):
        people(user)
    run(engineer, sim["panorama"])
    for s in admin.get("/api/v1/change-stages").json():
        if s["code"] in TEAMS:
            body = {k: s[k] for k in ("enabled", "due_hours", "emergency_due_hours", "emergency_timing")}
            r = admin.put(f"/api/v1/change-stages/{s['code']}", json=body | {"group_id": TEAMS[s["code"]]},
                headers={"If-Match": str(s["revision"])})  # fmt: skip
            assert r.status_code == 200, r.text
    owners = {o["display_name"]: o["id"] for o in admin.get("/api/v1/applications/owners").json()}
    r = admin.post("/api/v1/applications", json={"name": "Payroll", "owner_id": owners["Omkar Owner"]})
    assert r.status_code == 201, r.text
    scopes = {s.name: str(s.id) for s in db.scalars(select(Scope))}
    rules = {r.name: str(r.id) for r in db.scalars(select(PolicyRule))}
    return {"application": r.json()["id"], "scopes": scopes, "rules": rules, "owners": owners, "sim": sim}


@pytest.fixture
def form(world):
    def _form(**changed):
        return {
            "change_type": "add", "application_id": world["application"], "environment": "production",
            "sources": ["10.10.40.0/24"], "destinations": ["10.20.40.15"], "protocol": "tcp", "ports": "9443",
            "applications": ["ssl"], "source_zones": ["pay-app"], "destination_zones": ["pay-db"],
            "scope_id": world["scopes"]["DC-Pune"], "business_justification": "Payroll sends its nightly file to Pune",
            "implementation_at": when(), "expires_on": (utcnow() + timedelta(days=90)).date().isoformat(),
            "implementation_plan": "Add the rule in the evening", "rollback_plan": "Remove the rule again",
        } | changed  # fmt: skip

    return _form


def post(client, path, body, change=None, method="post"):
    headers = {"If-Match": str(change["revision"])} if change else {}
    return client.request(method, path, json=body, headers=headers)


@pytest.fixture
def submitted(people, form):
    def _submit(requester="firewall-engineer", **changed):
        c = people(requester)
        r = c.post(C, json=form(**changed))
        assert r.status_code == 201, r.text
        change = r.json()
        r = post(c, f"{C}/{change['id']}/submit", {}, change)
        assert r.status_code == 200, r.text
        return r.json()

    return _submit


def stage(change, code):
    return next(s for s in change["stages"] if s["code"] == code and s["round"] == change["round"])


def decide(client, change, code, approve=True, **body):
    change = client.get(f"{C}/{change['id']}").json()
    body = {"approve": approve, "comment": "" if approve else "Not like this"} | body
    if code == "change_management" and approve:
        body.setdefault("ticket", "CHG0040999")
    return post(client, f"{C}/{change['id']}/stages/{stage(change, code)['id']}/decision", body, change)


@pytest.fixture
def approved(people, submitted, db):
    def _approve(**changed):
        change = submitted(**changed)
        for code, user in STAGE_USERS.items():
            if stage(change, code)["timing"] == "before":
                r = decide(people(user), change, code)
                assert r.status_code == 200, r.text
                change = r.json()
                assert stage(change, code)["decided_by"]  # in the answer itself, not only after a reload
        assert change["status"] == "approved"
        # The planned time has come. It is part of what was approved, so the clock moves and not the date.
        return change

    return _approve


@pytest.fixture
def later(monkeypatch):
    """Two hours later, for the deployment only."""
    real = utcnow
    monkeypatch.setattr(deployment, "utcnow", lambda: real() + timedelta(hours=2))


@pytest.fixture
def executor(monkeypatch):
    monkeypatch.setattr(get_settings(), "executor", True)


def work(handed_over):
    """What the worker and the executor do with their queues."""
    while handed_over:
        what, deployment_id = handed_over.pop(0)
        with get_sessionmaker()() as db:
            {"prepare": deployment.make_preview, "execute": deployment.execute, "recheck": deployment.recheck}[what](
                db, deployment_id
            )


@pytest.fixture
def deploy(people, handed_over, executor, later):
    def _deploy(change, kind="deploy", first="firewall-engineer", second="firewall-engineer-2", **body):
        a, b = people(first), people(second)
        change = a.get(f"{C}/{change['id']}").json()
        r = post(a, f"{C}/{change['id']}/deployments", {"kind": kind} | body, change)
        assert r.status_code == 202, r.text
        work(handed_over)
        change = b.get(f"{C}/{change['id']}").json()
        last = change["deployments"][-1]
        if last["status"] != "ready":
            return change
        r = post(b, f"{C}/{change['id']}/deployments/{last['id']}/release", {"plan_hash": last["plan_hash"]}, change)
        assert r.status_code == 202, r.text
        assert r.json()["deployments"][-1]["released_by"]
        work(handed_over)
        return b.get(f"{C}/{change['id']}").json()

    return _deploy


def pune():
    return panos_sim.STORE.rules("DC-Pune", "pre-rulebase", "security")


# -- the whole way


def test_from_request_to_verified_rule_and_back(people, submitted, approved, deploy, db, run, sim):
    before = pune()
    change = approved()
    assert change["ticket"] == "CHG0040999" and [s["status"] for s in change["stages"]] == ["approved"] * 4
    done = deploy(change)
    d = done["deployments"][-1]
    assert (done["status"], d["status"]) == ("deployed", "succeeded"), d["reason"]
    assert d["verified_at"] and d["actual"] == d["planned"] and d["before"] is None
    name = d["planned"]["name"]
    assert name.startswith("FCR-") and name.endswith("PAYROLL")
    assert pune() == [*before, name] and d["snapshot_sha256"]
    assert {(o["what"], o["kind"]) for o in d["ours"]} == {("added", "security rule"), ("added", "service")}
    assert d["others"] == [] and all(f["ok"] for f in d["firewalls"]) and len(d["firewalls"]) == 2
    titles = [s["title"] for s in d["steps"]]
    assert titles.index("Snapshot") < titles.index(f"Add rule {name}") < titles.index("Committed to Panorama")
    assert titles[-1] == "Unlocked" and not panos_sim.STORE.locks
    # The next synchronisation gives the rule its owner and expiry date in the Hub.
    run(people("firewall-engineer"), sim["panorama"])
    rule = db.scalars(select(PolicyRule).where(PolicyRule.name == name)).one()
    assert (rule.application_name, rule.owner) == ("Payroll", "Omkar Owner") and rule.expires_on
    assert "CHG0040999" in rule.description
    back = deploy(done, "rollback", reason="The file transfer was moved elsewhere")
    assert (back["status"], back["deployments"][-1]["status"]) == ("rolled_back", "succeeded")
    assert pune() == before
    assert not any("HUB-" in e.get("name") for e in panos_sim.STORE.active["DC-Pune"].iterfind("service/entry"))
    events = [
        e["kind"] for e in people("auditor").get(f"{C}/{change['id']}/history", params={"limit": 200}).json()["items"]
    ]
    for kind in ("created", "submitted", "approved", "approved_all", "prepared", "released", "deploy_succeeded",
                 "rollback_succeeded"):  # fmt: skip
        assert kind in events


def test_modify_keeps_everything_else(approved, deploy, world):
    def element():
        rules = panos_sim.STORE.active["DC-Mumbai"].iterfind("pre-rulebase/security/rules/entry")
        return next(r for r in rules if r.get("name") == "PAY-APP-TO-DB")

    def values(tag):
        return [m.text for m in element().iterfind(f"{tag}/member")]

    profile = element().findtext("profile-setting/group/member")
    before = panos_sim.STORE.section("DC-Mumbai")
    done = deploy(
        approved(
            change_type="modify", rule_id=world["rules"]["PAY-APP-TO-DB"], scope_id=world["scopes"]["DC-Mumbai"],
            sources=["10.10.40.0/25"], destinations=["10.10.41.15"], ports="1521-1526", applications=["oracle"],
        )
    )  # fmt: skip
    d = done["deployments"][-1]
    assert done["status"] == "deployed", d["reason"]
    assert values("source") == ["10.10.40.0/25"] and values("service") == ["TCP-ORACLE"]  # same ports, same name
    assert element().findtext("profile-setting/group/member") == profile == "Strict"
    assert d["ours"][0]["fields"] == ["sources", "destinations"]
    back = deploy(done, "rollback", reason="The other half needs it as well")
    assert back["status"] == "rolled_back"
    assert panos_sim.STORE.section("DC-Mumbai") == before  # to the letter


@pytest.mark.parametrize("kind", ["disable", "remove"])
def test_disable_and_remove_and_their_way_back(approved, deploy, world, kind):
    names = panos_sim.STORE.rules("DC-Mumbai", "pre-rulebase", "security")
    empty = {"sources": [], "destinations": [], "protocol": None, "ports": "", "applications": [], "source_zones": [],
        "destination_zones": [], "expires_on": None}  # fmt: skip
    change = approved(
        change_type=kind, rule_id=world["rules"]["ERP-OLD-ACCESS"], scope_id=world["scopes"]["DC-Mumbai"], **empty
    )
    done = deploy(change)
    assert done["status"] == "deployed", done["deployments"][-1]["reason"]
    now = panos_sim.STORE.rules("DC-Mumbai", "pre-rulebase", "security")
    assert now == (names if kind == "disable" else [n for n in names if n != "ERP-OLD-ACCESS"])
    back = deploy(done, "rollback", reason="Somebody still needs the old system")
    assert back["status"] == "rolled_back", back["deployments"][-1]["reason"]
    assert panos_sim.STORE.rules("DC-Mumbai", "pre-rulebase", "security") == names  # in its old place


def test_placed_before_the_rule_that_would_block_it(approved, deploy, world):
    panos_sim.policy_data.RULES[("DC-Pune", "pre-rulebase", "security")].append(
        panos_sim.policy_data.rule("PUNE-DENY", "any>any", ["any"], ["any"], ["any"], ["any"], "deny", hits=5)
    )
    try:
        panos_sim.change_policy({})
        done = deploy(approved())
        assert done["status"] == "deployed", done["deployments"][-1]["reason"]
        assert pune()[-1] == "PUNE-DENY" and pune()[-2].startswith("FCR-")
    finally:
        panos_sim.policy_data.RULES[("DC-Pune", "pre-rulebase", "security")].pop()


# -- nothing without approval


def test_not_deployable_at_any_point_before_the_last_approval(people, submitted, handed_over, later, executor):
    engineer, change = people("firewall-engineer"), submitted()
    before = pune()
    for code, user in STAGE_USERS.items():
        current = engineer.get(f"{C}/{change['id']}").json()
        r = post(engineer, f"{C}/{change['id']}/deployments", {"kind": "deploy"}, current)
        assert r.status_code == 409, code
        assert decide(people(user), change, code).status_code == 200
    assert not handed_over and pune() == before


def test_requester_never_decides(people, form, world, db):
    """Not with the right role, not as a member of the team, and not in the database."""
    admin = people("platform-admin")
    # A second role, so the same person may request and approve in general.
    user = next(u for u in admin.get("/api/v1/users", params={"q": "security-approver"}).json()["items"])
    r = post(admin, f"/api/v1/users/{user['id']}/roles", {"roles": ["firewall_engineer"]}, method="put")
    assert r.status_code == 200, r.text
    me = people("security-approver")
    change = me.post(C, json=form()).json()
    change = post(me, f"{C}/{change['id']}/submit", {}, change).json()
    assert decide(people("app-owner"), change, "application_owner").status_code == 200
    r = decide(me, change, "security")
    assert r.status_code == 403 and r.json()["code"] == "own_request"
    row = db.scalars(select(ChangeStage).where(ChangeStage.code == "security")).one()
    row.status, row.decided_by_id, row.decided_at = "approved", row.change_id and user["id"], utcnow()
    with pytest.raises(DBAPIError, match="requester cannot decide"):
        db.commit()


def test_owner_cannot_submit_for_the_own_application(people, form, world):
    admin = people("platform-admin")
    mine = {"name": "Mine", "owner_id": world["owners"]["Farid Engineer"]}
    app = admin.post("/api/v1/applications", json=mine).json()
    c = people("firewall-engineer")
    change = c.post(C, json=form(application_id=app["id"])).json()
    r = post(c, f"{C}/{change['id']}/submit", {}, change)
    assert r.status_code == 422 and "your own request" in r.json()["detail"]


def test_only_the_right_person_decides_and_in_order(people, submitted):
    change = submitted()
    assert decide(people("viewer"), change, "application_owner").status_code == 403
    assert decide(people("security-approver"), change, "application_owner").status_code == 403
    assert decide(people("security-approver"), change, "security").json()["code"] == "wrong_status"  # not its turn
    assert decide(people("app-owner"), change, "application_owner").status_code == 200
    assert decide(people("network-approver"), change, "security").status_code == 403  # another team
    assert decide(people("app-owner"), change, "security").status_code == 403


def test_one_person_one_stage(people, submitted, world, db):
    admin = people("platform-admin")
    s = next(s for s in admin.get("/api/v1/change-stages").json() if s["code"] == "network")
    body = {k: s[k] for k in ("enabled", "due_hours", "emergency_due_hours", "emergency_timing")} | {"group_id": ""}
    assert post(admin, "/api/v1/change-stages/network", body, s, "put").status_code == 200
    change = submitted()
    decide(people("app-owner"), change, "application_owner")
    assert decide(people("security-approver"), change, "security").status_code == 200
    r = decide(people("security-approver"), change, "network")
    assert r.status_code == 403 and "another stage" in r.json()["detail"]


def test_last_stage_needs_the_servicenow_number(people, submitted):
    change = submitted()
    for code in ("application_owner", "security", "network"):
        decide(people(STAGE_USERS[code]), change, code)
    for bad in ("", "INC0040112", "CHG12", "CHG004011x"):
        assert (
            decide(people("change-manager"), change, "change_management", ticket=bad).json()["code"] == "ticket_needed"
        )
    assert (
        decide(people("change-manager"), change, "change_management", ticket="chg0040112").json()["ticket"]
        == "CHG0040112"
    )


def test_a_decision_is_final(people, submitted, db):
    change = submitted()
    decide(people("app-owner"), change, "application_owner")
    with pytest.raises(DBAPIError, match="final"):
        db.execute(update(ChangeStage).where(ChangeStage.code == "application_owner").values(status="pending",
            decided_by_id=None, decided_at=None))  # fmt: skip


def test_rejected_edited_and_resubmitted_starts_again(people, submitted, form):
    c, change = people("firewall-engineer"), submitted()
    decide(people("app-owner"), change, "application_owner")
    assert decide(people("security-approver"), change, "security", False, comment="").status_code == 422  # say why
    r = decide(people("security-approver"), change, "security", False)
    assert r.json()["status"] == "rejected"
    assert post(people("firewall-engineer-2"), f"{C}/{change['id']}", form(), r.json(), "put").status_code == 403
    edited = post(c, f"{C}/{change['id']}", form(ports="9444"), r.json(), "put").json()
    again = post(c, f"{C}/{change['id']}/submit", {"comment": "Now with the right port"}, edited).json()
    assert (
        again["round"] == 2
        and [s["status"] for s in again["stages"] if s["round"] == 2] == ["pending"] + ["waiting"] * 3
    )
    assert again["stages"][0]["status"] == "approved"  # the old decision stays in the record, and counts for nothing


def test_what_was_approved_cannot_be_changed_afterwards(people, approved, form, handed_over, later, executor, db):
    c, change = people("firewall-engineer"), approved()
    assert post(c, f"{C}/{change['id']}", form(ports="1-65535"), change, "put").json()["code"] == "not_editable"
    # Even somebody with access to the database does not get other content deployed.
    db.execute(update(ChangeRequest).values(destinations=["10.0.0.0/8"]))
    db.commit()
    r = post(c, f"{C}/{change['id']}/deployments", {"kind": "deploy"}, change)
    assert r.status_code == 409 and "changed after the approval" in r.json()["detail"]


# -- nothing without a second person


def ready(people, change, handed_over):
    a = people("firewall-engineer")
    r = post(a, f"{C}/{change['id']}/deployments", {"kind": "deploy"}, a.get(f"{C}/{change['id']}").json())
    assert r.status_code == 202, r.text
    work(handed_over)
    return a.get(f"{C}/{change['id']}").json()


def release(client, change, **body):
    d = change["deployments"][-1]
    return post(
        client, f"{C}/{change['id']}/deployments/{d['id']}/release", {"plan_hash": d["plan_hash"]} | body, change
    )


def test_preview_writes_nothing_and_release_needs_somebody_else(people, approved, handed_over, later, executor):
    before = pune()
    change = ready(people, approved(), handed_over)
    d = change["deployments"][-1]
    assert d["status"] == "ready" and "entry name=" in d["proposed"] and d["operations"]
    assert pune() == before and not panos_sim.STORE.log  # not one writing command
    r = release(people("firewall-engineer"), change)
    assert r.status_code == 403 and r.json()["code"] == "second_person"
    assert release(people("viewer"), change).status_code == 403
    assert release(people("platform-admin"), change).status_code == 403
    assert release(people("firewall-engineer-2"), change, plan_hash="0" * 64).json()["code"] == "plan_changed"
    assert not handed_over and pune() == before


def test_requester_cannot_release_what_a_colleague_prepared(people, approved, handed_over, later, executor):
    change = approved()
    b = people("firewall-engineer-2")
    post(b, f"{C}/{change['id']}/deployments", {"kind": "deploy"}, change)
    work(handed_over)
    change = b.get(f"{C}/{change['id']}").json()
    assert release(people("firewall-engineer"), change).json()["code"] == "second_person"
    assert release(people("change-manager"), change).status_code == 202


def test_not_before_the_planned_time(people, approved, handed_over, executor):
    change = ready(people, approved(), handed_over)
    assert release(people("firewall-engineer-2"), change).json()["code"] == "too_early"


def test_approval_expires(people, approved, monkeypatch):
    change = approved()
    real = utcnow
    monkeypatch.setattr(deployment, "utcnow", lambda: real() + timedelta(days=16))
    c = people("firewall-engineer")
    r = post(c, f"{C}/{change['id']}/deployments", {"kind": "deploy"}, change)
    assert r.status_code == 409 and "expired" in r.json()["detail"]


@pytest.mark.parametrize(
    "values",
    [
        "status = 'released', released_by_id = prepared_by_id",
        "status = 'succeeded'",
        "status = 'running'",
        "status = 'succeeded', verified_at = now()",
    ],
)
def test_the_database_refuses_shortcuts(people, approved, handed_over, later, executor, db, values):
    ready(people, approved(), handed_over)
    with pytest.raises(DBAPIError):
        db.execute(text(f"UPDATE change_deployments SET {values}"))


def test_the_database_refuses_an_unproven_success(submitted, db):
    submitted()
    for status in ("deployed", "rolled_back"):
        with pytest.raises(DBAPIError, match="no verified"):
            db.execute(update(ChangeRequest).values(status=status))
        db.rollback()


def test_a_deployment_without_approval_cannot_be_released_in_the_database(submitted, db):
    change = submitted()
    users = [
        r[0] for r in db.execute(text("SELECT id FROM users WHERE email LIKE 'firewall-engineer%' ORDER BY email DESC"))
    ]
    with pytest.raises(DBAPIError, match="not approved"):
        db.execute(
            text(
                "INSERT INTO change_deployments (id, change_id, number, kind, status, prepared_by_id, prepared_at, "
                "released_by_id) VALUES (gen_random_uuid(), :c, 1, 'deploy', 'released', :a, now(), "
                "(SELECT id FROM users WHERE email LIKE 'auditor%' OR email LIKE 'change-manager%' LIMIT 1))"
            ),
            {"c": change["id"], "a": users[0]},
        )


def test_history_and_log_can_only_be_added_to(submitted, db):
    submitted()
    for sql in ("UPDATE change_events SET comment = 'x'", "DELETE FROM change_events", "DELETE FROM change_steps",
                "DELETE FROM change_requests", "DELETE FROM change_stages",
                "DELETE FROM change_deployments"):  # fmt: skip
        with pytest.raises(DBAPIError, match="permission denied"):
            db.execute(text(sql))
        db.rollback()


# -- the executor trusts nobody


def test_only_the_executor_process_writes(people, approved, handed_over, later):
    change = ready(people, approved(), handed_over)
    assert release(people("firewall-engineer-2"), change).status_code == 202
    with get_sessionmaker()() as db, pytest.raises(RuntimeError, match="Only the executor"):
        deployment.execute(db, handed_over[0][1])


def test_the_api_and_the_worker_never_load_the_writer():
    code = "import app.main, app.worker, sys; app.main.create_app(); print('connectors.panos.writer' in sys.modules)"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert out.stdout.strip() == "False", out.stderr


def test_content_changed_after_the_release_is_not_deployed(people, approved, handed_over, later, executor, db):
    before = pune()
    change = ready(people, approved(), handed_over)
    assert release(people("firewall-engineer-2"), change).status_code == 202
    db.execute(update(ChangeRequest).values(sources=["any"]))
    db.commit()
    work(handed_over)
    done = people("auditor").get(f"{C}/{change['id']}").json()
    assert done["status"] == "failed" and "changed after the approval" in done["deployments"][-1]["reason"]
    assert pune() == before and not panos_sim.STORE.log


def test_configuration_changed_after_the_preview(people, approved, handed_over, later, executor):
    change = ready(people, approved(), handed_over)
    assert release(people("firewall-engineer-2"), change).status_code == 202
    panos_sim.change_policy({"remove": ["PAY-DR-REPLICATION"]})
    work(handed_over)
    done = people("auditor").get(f"{C}/{change['id']}").json()
    assert done["status"] == "failed" and "since the preview" in done["deployments"][-1]["reason"]
    assert not any(n.startswith("FCR") for n in pune()) and not panos_sim.STORE.locks


def test_rule_changed_on_panorama_after_the_submission(approved, deploy, world):
    change = approved(
        change_type="modify", rule_id=world["rules"]["PAY-APP-TO-DB"], scope_id=world["scopes"]["DC-Mumbai"],
        sources=["10.10.40.0/25"], destinations=["10.10.41.15"], ports="1521-1526", applications=["oracle"],
    )  # fmt: skip
    panos_sim.change_policy({"change": {"PAY-APP-TO-DB": {"action": "deny"}}})
    done = deploy(change)
    d = done["deployments"][-1]
    assert d["status"] == "blocked" and "changed on Panorama after the request" in d["reason"]
    assert done["status"] == "approved"


def test_a_release_runs_once(people, approved, handed_over, later, executor):
    change = ready(people, approved(), handed_over)
    release(people("firewall-engineer-2"), change)
    twice = list(handed_over)
    work(handed_over)
    log = list(panos_sim.STORE.log)
    work(twice)
    assert panos_sim.STORE.log == log


def test_live_systems_are_off_by_default(people, approved, handed_over, later, executor, db):
    """The switch on the server and the credential are both needed."""
    from app.modules.integrations.infrastructure import Integration

    change = approved()
    db.execute(update(Integration).values(data_origin="live"))
    db.commit()
    from app.modules.firewalls import infrastructure

    row = db.scalars(select(Integration).where(Integration.type == "panorama")).one()
    with pytest.raises(infrastructure.ConnectorError, match="switched off"):
        infrastructure.open_writer(get_settings(), row)
    assert change["status"] == "approved"


# -- failures are never a success


FAULTS = {
    "pending": ("failed", "uncommitted work"), "locked": ("failed", "locked by another-admin"),
    "write": ("failed", "refused the command"), "invalid": ("failed", "does not accept"),
    "commit": ("failed", "refused the commit"), "drift": ("incomplete", "missing"),
    "push": ("incomplete", "not every firewall"), "silent": ("incomplete", "not proven"),
}  # fmt: skip


@pytest.mark.parametrize("fault", FAULTS)
def test_every_kind_of_failure(people, approved, handed_over, later, executor, simulator, fault):
    before = panos_sim.STORE.section("DC-Pune")
    change = ready(people, approved(), handed_over)
    release(people("firewall-engineer-2"), change)
    simulator["fault"] = fault
    work(handed_over)
    simulator["fault"] = "none"
    done = people("firewall-engineer").get(f"{C}/{change['id']}").json()
    d = done["deployments"][-1]
    status, words = FAULTS[fault]
    assert (done["status"], d["status"]) == (status, status), d["reason"]
    assert words in d["reason"], d["reason"]
    assert d["verified_at"] is None and not panos_sim.STORE.locks
    if status == "failed":
        assert "Nothing was changed" in d["reason"]
        assert panos_sim.STORE.section("DC-Pune") == before and not panos_sim.STORE.dirty
    titles = [n["title"] for n in people("firewall-engineer").get("/api/v1/notifications").json()["items"]]
    assert any("failed" in t or "needs attention" in t for t in titles)
    actions = (
        people("auditor").get("/api/v1/audit-events", params={"action": f"change.deploy_{status}"}).json()["items"]
    )
    assert actions[0]["outcome"] == "failure"


def test_failed_change_can_be_tried_again(approved, deploy, simulator):
    change = approved()
    simulator["fault"] = "rules"
    assert deploy(change)["deployments"][-1]["status"] == "blocked"
    simulator["fault"] = "none"
    assert deploy(change)["status"] == "deployed"


def test_disconnected_firewall_leaves_it_incomplete(approved, deploy, world):
    """DEL-BR02-FW01 is not connected."""
    done = deploy(
        approved(
            scope_id=world["scopes"]["Branches"], sources=["10.31.5.0/24"], destinations=["10.20.40.15"],
            source_zones=["trust"], destination_zones=["dc"],
        )
    )  # fmt: skip
    d = done["deployments"][-1]
    assert done["status"] == "incomplete" and "DEL-BR02-FW01" in d["reason"]
    assert [f["hostname"] for f in d["firewalls"] if not f["ok"]] == ["DEL-BR02-FW01"]


def test_second_push_and_second_look(people, approved, deploy, handed_over, later, executor, simulator):
    change = ready(people, approved(), handed_over)
    release(people("firewall-engineer-2"), change)
    simulator["fault"] = "push"
    work(handed_over)
    simulator["fault"] = "none"
    c = people("firewall-engineer")
    done = c.get(f"{C}/{change['id']}").json()
    url = f"{C}/{change['id']}/deployments/{done['deployments'][-1]['id']}/recheck"
    assert c.post(url).status_code == 202
    work(handed_over)
    assert c.get(f"{C}/{change['id']}").json()["status"] == "incomplete"  # looking does not make it better
    log = list(panos_sim.STORE.log)
    done = deploy(done, "push")
    assert done["status"] == "deployed" and panos_sim.STORE.log == log  # nothing was written again


def test_rollback_refuses_when_somebody_worked_on_the_rule(approved, deploy, world):
    empty = {"sources": [], "destinations": [], "protocol": None, "ports": "", "applications": [], "source_zones": [],
        "destination_zones": [], "expires_on": None}  # fmt: skip
    done = deploy(
        approved(change_type="disable", rule_id=world["rules"]["ERP-OLD-ACCESS"], scope_id=world["scopes"]["DC-Mumbai"],
            **empty)
    )  # fmt: skip
    entry = next(e for e in panos_sim.STORE.active["DC-Mumbai"].iter("entry") if e.get("name") == "ERP-OLD-ACCESS")
    entry.find("description").text = "Edited by hand"
    panos_sim.STORE.revert()
    back = deploy(done, "rollback", reason="Somebody still needs the old system")
    d = back["deployments"][-1]
    assert d["status"] == "blocked" and "by hand" in d["reason"] and back["status"] == "deployed"


def test_rollback_needs_a_reason_and_a_second_person(people, approved, deploy, handed_over):
    done = deploy(approved())
    c = people("firewall-engineer-2")
    r = post(c, f"{C}/{done['id']}/deployments", {"kind": "rollback", "reason": "no"}, done)
    assert r.status_code == 422
    body = {"kind": "rollback", "reason": "The transfer was moved"}
    change = post(c, f"{C}/{done['id']}/deployments", body, done).json()
    work(handed_over)
    change = c.get(f"{C}/{done['id']}").json()
    assert release(c, change).json()["code"] == "second_person"


def test_failed_rollback_leaves_the_change_deployed(people, approved, deploy, handed_over, simulator):
    done = deploy(approved())
    c = people("firewall-engineer")
    post(c, f"{C}/{done['id']}/deployments", {"kind": "rollback", "reason": "The transfer was moved"}, done)
    work(handed_over)
    change = c.get(f"{C}/{done['id']}").json()
    release(people("firewall-engineer-2"), change)
    simulator["fault"] = "commit"
    work(handed_over)
    after = c.get(f"{C}/{done['id']}").json()
    assert (after["status"], after["deployments"][-1]["status"]) == ("deployed", "failed")


def test_dead_executor(people, approved, handed_over, later, executor, db):
    change = ready(people, approved(), handed_over)
    release(people("firewall-engineer-2"), change)
    db.execute(
        update(ChangeDeployment).values(
            status="running", released_at=utcnow() - timedelta(hours=3), commit_started_at=utcnow() - timedelta(hours=3)
        )
    )
    db.commit()
    assert deployment.close_stuck(db) == 1
    assert people("auditor").get(f"{C}/{change['id']}").json()["status"] == "incomplete"
    work(handed_over)  # the late message finds nothing to do
    assert not panos_sim.STORE.log


# -- emergency


def test_emergency_two_approvals_then_review(people, submitted, deploy, monkeypatch):
    change = submitted(emergency=True, implementation_at=when(6))
    assert {s["code"]: s["timing"] for s in change["stages"]} == {
        "application_owner": "after", "security": "before", "network": "before",
        "change_management": "after"}  # fmt: skip
    decide(people("security-approver"), change, "security")
    r = decide(people("network-approver"), change, "network")
    assert r.json()["status"] == "approved"
    done = deploy(change)  # before the planned time, because it is an emergency
    assert done["status"] == "deployed", done["deployments"][-1]["reason"]
    reviews = {s["code"]: s for s in done["stages"] if s["timing"] == "after"}
    assert all(s["status"] == "pending" and s["due_at"] for s in reviews.values())
    assert decide(people("app-owner"), change, "application_owner").status_code == 200
    r = decide(people("change-manager"), change, "change_management", False)
    assert r.json()["status"] == "deployed"  # it is on the firewalls, and the screen must not hide that
    titles = [n["title"] for n in people("firewall-engineer").get("/api/v1/notifications").json()["items"]]
    assert any("rejects the emergency change" in t for t in titles)


def test_escalation(people, submitted, world, db):
    admin = people("platform-admin")
    s = next(s for s in admin.get("/api/v1/change-stages").json() if s["code"] == "application_owner")
    body = {k: s[k] for k in ("enabled", "due_hours", "emergency_due_hours", "emergency_timing")}
    body |= {"escalation_group_id": "dev-group-change-team"}
    assert post(admin, "/api/v1/change-stages/application_owner", body, s, "put").status_code == 200
    change = submitted()
    boss = people("change-manager")
    assert decide(boss, change, "application_owner").status_code == 403
    db.execute(update(ChangeStage).where(ChangeStage.status == "pending").values(due_at=utcnow() - timedelta(hours=1)))
    db.commit()
    assert changes.escalate_overdue(db) == 1 and changes.escalate_overdue(db) == 0
    assert "Escalated" in boss.get("/api/v1/notifications").json()["items"][0]["title"]
    assert boss.get(C, params={"view": "decide"}).json()["items"][0]["id"] == change["id"]
    assert decide(boss, change, "application_owner").status_code == 200
    now = people("firewall-engineer").get(f"{C}/{change['id']}").json()
    url = f"{C}/{change['id']}/stages/{stage(now, 'security')['id']}/escalate"
    assert people("firewall-engineer").post(url, json={"reason": "The file is due tonight"}).status_code == 200
    assert people("firewall-engineer").post(url, json={"reason": "Again"}).status_code == 409


# -- validation


def results(client, body):
    r = client.post(f"{C}/validate", json=body)
    assert r.status_code == 200, r.text
    return {x["code"]: x for x in r.json()["results"]}, r.json()["blocked"]


@pytest.mark.parametrize(
    ("changed", "code", "status"),
    [
        ({"sources": ["10.1.1.300"]}, "source", "failed"), ({"sources": ["10.10.40.5/24"]}, "source", "failed"),
        ({"destinations": ["10.0.0.0/33"]}, "destination", "failed"), ({"sources": []}, "source", "failed"),
        ({"sources": ["10.10.40.0/24", "10.10.40.7"]}, "source", "warning"),
        ({"ports": "443-80"}, "protocol", "failed"), ({"ports": "70000"}, "protocol", "failed"),
        ({"ports": "0"}, "protocol", "failed"), ({"ports": ""}, "protocol", "failed"),
        ({"protocol": "icmp"}, "protocol", "failed"), ({"applications": ["ntp"]}, "applications", "failed"),
        ({"applications": []}, "applications", "warning"), ({"source_zones": ["pay-ap"]}, "zones", "warning"),
        ({"source_zones": []}, "zones", "failed"), ({"expires_on": None}, "dates", "warning"),
        ({"implementation_at": when(-5)}, "dates", "failed"), ({"rollback_plan": ""}, "texts", "failed"),
        ({"targets": ["0079SIM00001"]}, "firewalls", "failed"),
        ({"sources": ["any"], "destinations": ["any"], "ports": "1-65535", "applications": []}, "any-any", "failed"),
        ({"sources": ["10.0.0.0/8"]}, "broad-source", "warning"),
        ({"ports": "23", "applications": ["telnet"]}, "unnecessary-service", "warning"),
    ],
)  # fmt: skip
def test_validation_finds(people, form, changed, code, status):
    found, blocked = results(people("firewall-engineer"), form(**changed))
    assert found[code]["status"] == status, found
    assert blocked == (status == "failed") and (status == "failed" or found[code]["advice"])


def test_validation_compares_with_the_policy(people, form, world):
    c = people("firewall-engineer")
    found, blocked = results(c, form())
    assert not blocked and found["duplicate"]["status"] == found["conflict"]["status"] == "passed"
    # PAY-DR-REPLICATION allows this already.
    same = form(sources=["10.10.41.7"], destinations=["10.20.41.9"], ports="1521", applications=["oracle"],
        source_zones=["pay-db"])  # fmt: skip
    found, blocked = results(c, same)
    assert blocked and "PAY-DR-REPLICATION" in found["duplicate"]["detail"]
    # GLB-BLOCK-QUARANTINE of the group above blocks this source, whatever this device group says.
    found, blocked = results(c, form(sources=["198.51.100.66"]))
    assert blocked and "GLB-BLOCK-QUARANTINE" in found["conflict"]["detail"]


def test_validation_blocks_the_submission(people, form):
    c = people("firewall-engineer")
    change = c.post(C, json=form(ports="443-80")).json()
    r = post(c, f"{C}/{change['id']}/submit", {}, change)
    assert r.status_code == 422 and r.json()["code"] == "validation_blocked"
    assert c.get(f"{C}/{change['id']}").json()["validation"]


def test_same_request_twice(people, submitted, form, world):
    submitted()
    found, blocked = results(people("firewall-engineer-2"), form())
    assert blocked and "already asks" in found["requests"]["detail"]


# -- who sees what


def test_drafts_are_private_and_lists_agree(people, form, submitted):
    c = people("firewall-engineer")
    draft = c.post(C, json=form(ports="9999")).json()
    other = people("firewall-engineer-2")
    assert other.get(f"{C}/{draft['id']}").status_code == 404
    submitted()
    assert len(other.get(C).json()["items"]) == other.get(f"{C}/count").json()["count"] == 1
    assert len(c.get(C, params={"view": "mine"}).json()["items"]) == 2
    assert (
        people("app-owner").get(C, params={"view": "decide"}).json()["items"][0]["waiting_for"] == "Application owner"
    )
    assert people("viewer").get(C, params={"view": "decide"}).json()["items"] == []
    r = other.get(f"{C}/export")
    sheet = openpyxl.load_workbook(io.BytesIO(r.content)).active
    assert sheet.max_row == 2 and sheet["A2"].value.startswith("FCR-")
    assert other.get("/api/v1/search", params={"q": sheet["A2"].value}).json()["hits"][0]["kind"] == "change"


def test_device_group_limit_holds_for_changes(people, submitted, form, world, as_user):
    admin, change = people("platform-admin"), submitted()
    body = {"name": "Branches", "group_id": "dev-group-branch-team", "scope_ids": [world["scopes"]["Branches"]]}
    assert admin.post("/api/v1/access/rules", json=body).status_code == 201
    assert admin.put("/api/v1/access", json={"limited": True}).status_code == 200
    c = as_user("branch-engineer")
    assert c.get(C).json()["items"] == [] and c.get(f"{C}/{change['id']}").status_code == 404
    assert c.get(f"{C}/{change['id']}/history").status_code == 404
    assert c.post(C, json=form()).status_code == 422  # not even a draft for a device group of others
    assert c.post(C, json=form(scope_id=world["scopes"]["Branches"])).status_code == 201
    # The owner of the application works in no device group, and still has to decide.
    assert decide(people("app-owner"), change, "application_owner").status_code == 200


def test_withdraw_and_cancel(people, approved, handed_over, later):
    c, change = people("firewall-engineer"), approved()
    change = ready(people, change, handed_over)
    r = post(c, f"{C}/{change['id']}/withdraw", {"reason": "Wrong address"}, change)
    assert r.json()["status"] == "draft" and r.json()["deployments"][-1]["status"] == "discarded"
    r = post(c, f"{C}/{change['id']}/cancel", {"reason": "Not needed"}, r.json())
    assert r.json()["status"] == "cancelled"
    assert post(c, f"{C}/{change['id']}/submit", {}, r.json()).status_code == 409


# -- set-up


def test_stages_keep_two_approvals(people, world):
    admin = people("platform-admin")
    for s in itertools.islice((s for s in admin.get("/api/v1/change-stages").json() if s["code"] != "network"), 3):
        body = {k: s[k] for k in ("due_hours", "emergency_due_hours", "emergency_timing", "group_id")} | {
            "enabled": False
        }
        r = post(admin, f"/api/v1/change-stages/{s['code']}", body, s, "put")
        assert r.status_code == (200 if s["code"] == "application_owner" else 422), r.text
        if s["code"] != "application_owner":
            break


def test_an_integration_with_changes_stays(people, submitted, world):
    submitted()
    r = people("platform-admin").delete(f"/api/v1/integrations/{world['sim']['panorama']}")
    assert r.status_code == 409 and r.json()["code"] == "has_changes"


def test_write_credential_rules(people):
    admin = people("platform-admin")
    read = {"vault_name": "kv-nsh", "secret_name": "read"}
    body = {"name": "HQ", "type": "panorama", "base_url": "https://pan.example.com", "credential": read}
    same = body | {"write_credential": read | {"account_name": "hub"}}
    assert admin.post("/api/v1/integrations", json=same).status_code == 422
    good = body | {"write_credential": {"vault_name": "kv-exec", "secret_name": "write", "account_name": "hub-changes"}}
    r = admin.post("/api/v1/integrations", json=good)
    assert r.status_code == 201 and {c["purpose"] for c in r.json()["credentials"]} == {"read", "write"}
    single = body | {"name": "X", "type": "panos", "base_url": "https://fw.example.com",
        "write_credential": good["write_credential"]}  # fmt: skip
    assert admin.post("/api/v1/integrations", json=single).status_code == 422


def test_synchronisation_job_links_rules(world, db):
    with get_sessionmaker()() as other:
        assert changes.link_rules(other, world["sim"]["panorama"]) == 0
    assert jobs
