"""Access by device group. A limited user must not learn about anything else, by any road."""

import io
import json
import re

import openpyxl
import pytest
from sqlalchemy import func, select

from app.core.db import get_sessionmaker
from app.modules.assessment.infrastructure import Finding
from app.modules.firewalls.infrastructure import Firewall, Scope
from app.modules.jobs import application as jobs
from app.modules.notifications.infrastructure import Notification
from app.modules.policies.infrastructure import PolicyObject, PolicyRule
from tests.integration.test_access_control import GUARDED, SIGNED_IN_ONLY

GROUP = "dev-group-branch-team"
# Nothing of these may reach somebody who works in Branches.
HIDDEN_RULES = re.compile(r"\b(PAY-|ERP-|WEB-IN|MAIL-IN|PARTNER-|DMZ-|ADMIN-SSH|AZ-|AWS-|DC-ALLOW|SITE-|NAT-WEB|TMP-V)")


@pytest.fixture
def world(as_user, sim, run, queued):
    """Both simulated systems, synchronised and assessed."""
    c = as_user("firewall-engineer")
    run(c, sim["panorama"])
    run(c, sim["panos"])
    assert c.post("/api/v1/assessment/run").status_code == 202
    with get_sessionmaker()() as db:
        jobs.run(db, queued.pop())
    return c


@pytest.fixture
def places(world, db):
    return {s.name: s.id for s in db.scalars(select(Scope))}


@pytest.fixture
def limit(as_user, places):
    """Give an Entra group some device groups and switch the limit on."""

    def _limit(*names, group=GROUP, on=True, **more):
        admin = as_user("platform-admin")
        body = {"name": group, "group_id": group, "scope_ids": [str(places[n]) for n in names]} | more
        r = admin.post("/api/v1/access/rules", json=body)
        assert r.status_code == 201, r.text
        everyone = {"name": "SOC", "group_id": "dev-group-security-analyst", "all_firewalls": True}
        assert admin.post("/api/v1/access/rules", json=everyone).status_code in (201, 409)
        assert admin.put("/api/v1/access", json={"limited": on}).status_code == 200
        return r.json()["rules"]

    return _limit


@pytest.fixture
def branch(limit, as_user):
    limit("Branches")
    return as_user("branch-engineer")


@pytest.fixture
def full(branch, as_user):
    """Colleagues who see everything: one who edits the inventory, one who works on findings."""
    admin, analyst = as_user("platform-admin"), as_user("security-analyst")
    return {"firewalls": admin, "rules": admin, "findings": analyst}


@pytest.fixture
def hidden(world, db, places):
    """Everything outside Branches: ids to guess, and words that must not appear."""
    from app.modules.firewalls.infrastructure import FirewallScope

    mine = set(db.scalars(select(FirewallScope.firewall_id).where(FirewallScope.scope_id == places["Branches"])))
    others = [f for f in db.scalars(select(Firewall)) if f.id not in mine]
    assert mine and len(others) >= 8
    foreign = [r for r in db.scalars(select(PolicyRule)) if HIDDEN_RULES.match(r.name)]
    rule_ids = [r.id for r in foreign]
    return {
        "firewalls": [f.id for f in others],
        "words": {f.hostname for f in others} | {f.external_id for f in others if f.external_id}
        | {f.management_ip for f in others if f.management_ip}
        | {n for n in places if n.startswith(("DC-", "DMZ", "Cloud-", "Datacenters", "Decom"))}
        | {"STK-DC-MUMBAI", "STK-DC-PUNE", "STK-CLOUD", "TPL-DC-NETWORK", "TPL-CLOUD-NETWORK"},
        "rules": rule_ids,
        "findings": list(db.scalars(select(Finding.id).where(Finding.rule_id.in_(rule_ids)))),
    }  # fmt: skip


def _leaks(answer, words):
    return {w for w in words if re.search(rf"(?<![\w.]){re.escape(w)}(?![\w.])", answer)} | set(
        HIDDEN_RULES.findall(answer)
    )


def _text(r):
    if "spreadsheetml" in r.headers.get("content-type", ""):
        book = openpyxl.load_workbook(io.BytesIO(r.content))
        return json.dumps([[str(c) for c in row] for sheet in book for row in sheet.iter_rows(values_only=True)])
    return r.text


def test_nothing_changes_until_it_is_switched_on(world, as_user, limit):
    before = world.get("/api/v1/firewalls/summary").json()["total"]
    limit("Branches", on=False)
    assert as_user("branch-engineer").get("/api/v1/firewalls/summary").json()["total"] == before
    assert as_user("branch-engineer").get("/api/v1/me").json()["limited_to"] is None


def test_every_list_export_and_count_is_limited(branch, hidden, places):
    """Every GET route, with the ids of visible things where a route needs one."""
    first = lambda path: branch.get(f"/api/v1/{path}", params={"limit": 200}).json()["items"]  # noqa: E731
    known = {
        "firewall_id": [f["id"] for f in first("firewalls")],
        "rule_id": [r["id"] for r in first("firewall-rules")],
        "finding_id": [f["id"] for f in first("findings")],
        "integration_id": [i["id"] for i in branch.get("/api/v1/integrations").json()],
        "job_id": [j["id"] for j in first("jobs")],
    }
    assert all(known.values())
    visited = 0
    for method, path in sorted({(m, p) for m, p, _, _ in GUARDED} | SIGNED_IN_ONLY):
        if method != "GET" or "step-up" in path or "audit" in path:
            continue
        name = (re.findall(r"\{(\w+)\}", path) or [None])[0]
        for value in known.get(name, []) if name else [None]:
            for params in ({}, {"limit": 200}, {"q": "fw"}, {"q": "10."}):
                r = branch.get(path.replace(f"{{{name}}}", str(value)) if name else path, params=params)
                if r.status_code == 200:
                    visited += 1
                    assert not (found := _leaks(_text(r), hidden["words"])), f"{path} {params}: {found}"
                else:
                    assert r.status_code in (403, 404, 422), f"{path} {params}: {r.status_code} {r.text}"
    assert visited > 100


def test_counts_agree_with_the_lists(branch, world):
    summary = branch.get("/api/v1/firewalls/summary").json()
    listed = branch.get("/api/v1/firewalls", params={"limit": 200}).json()["items"]
    assert summary["total"] == len(listed) == 4
    dashboard = branch.get("/api/v1/dashboard/summary").json()
    assert dashboard["firewalls"]["total"] == 4
    rules = branch.get("/api/v1/firewall-rules", params={"limit": 200}).json()["items"]
    names = {r["name"] for r in rules}
    # Its own rules and those of the groups above, which its firewalls run as well.
    assert {"BR-USERS-TO-DC", "GLB-DENY-ALL", "NAT-BR-INTERNET"} <= names and not _leaks(str(names), set())
    counted = branch.get("/api/v1/firewall-rules/summary").json()
    assert counted["security"] + counted["nat"] == len(rules)
    assert branch.get("/api/v1/firewall-rules/count").json()["count"] == len(rules)
    assert branch.get("/api/v1/assessment/summary").json()["rules"] == len(rules)
    assert branch.get("/api/v1/assessment/trend").json() == []
    assert world.get("/api/v1/assessment/trend").status_code == 200


def test_rule_of_a_group_above_shows_only_own_firewalls(branch):
    rule = branch.get("/api/v1/firewall-rules", params={"q": "GLB-DENY-ALL"}).json()["items"][0]
    detail = branch.get(f"/api/v1/firewall-rules/{rule['id']}").json()
    assert len(detail["firewalls"]) == 4


ROADS = {
    "firewalls": ("/firewalls/{}", "/firewalls/{}/health"),
    "rules": (
        "/firewall-rules/{}", "/firewall-rules/{}/history", "/firewall-rules/{}/usage", "/rule-usage/{}",
        "/findings?rule={}", "/findings/count?rule={}",
    ),
    "findings": ("/findings/{}", "/findings/{}/history"),
}  # fmt: skip


def _empty(r):
    if r.status_code == 404:
        return True
    body = r.json()
    return r.status_code == 200 and body in (None, {"count": 0}, {"items": [], "next_cursor": None})


def test_guessed_ids_do_not_exist(branch, full, hidden):
    path = f"/api/v1/firewall-rules/{hidden['rules'][0]}/details"  # so that there is a history to hide
    assert full["rules"].put(path, json={"owner": "x"}, headers={"If-Match": "1"}).status_code == 200
    for kind, paths in ROADS.items():
        assert hidden[kind]
        for path in paths:
            url = f"/api/v1{path}"
            # The road is real: an unrestricted user gets something for at least one of them.
            assert any(not _empty(full[kind].get(url.format(i))) for i in hidden[kind]), path
            for i in hidden[kind]:
                r = branch.get(url.format(i))
                assert _empty(r), f"{path}: {r.status_code} {r.text[:200]}"


def test_hidden_things_cannot_be_changed(branch, full, hidden):
    """The same request that works for an unrestricted colleague finds nothing here."""

    def attempts(kind, i):
        if kind == "rules":
            yield "PUT", f"/firewall-rules/{i}/details", {"owner": "x"}
        elif kind == "firewalls":
            yield "PUT", f"/firewalls/{i}", {"metadata": {"location": "x"}}
        else:
            yield "POST", f"/findings/{i}/comments", {"comment": "x"}
            yield "POST", f"/findings/{i}/assign", {"user_id": None}
            yield "POST", f"/findings/{i}/status", {"status": "under_review"}
            yield "POST", f"/findings/{i}/close", {"comment": "It is fixed now"}
            yield "POST", f"/findings/{i}/exception", {"reason": "because it is needed", "until": "2027-06-01"}

    for kind in ROADS:
        for i in hidden[kind]:
            for method, path, body in attempts(kind, i):
                r = branch.request(method, f"/api/v1{path}", json=body, headers={"If-Match": "1"})
                assert r.status_code == 404, f"{path}: {r.status_code} {r.text}"
        for method, path, body in attempts(kind, hidden[kind][0]):
            r = full[kind].request(method, f"/api/v1{path}", json=body, headers={"If-Match": "1"})
            assert r.status_code not in (404, 405, 422), f"{path}: {r.status_code} {r.text}"


def test_filters_do_not_reveal_hidden_groups(branch, full, hidden, places):
    for name in ("DC-Mumbai", "DMZ"):
        for path in ("firewall-rules", "firewalls", "policy-objects"):
            url, params = f"/api/v1/{path}", {"scope": str(places[name]), "limit": 200}
            assert full["rules"].get(url, params=params).json()["items"], path
            r = branch.get(url, params=params)
            assert r.status_code in (200, 404, 422), path
            assert not _leaks(r.text, hidden["words"]), path
    for path in ("firewall-rules", "findings", "rule-usage"):
        r = branch.get(f"/api/v1/{path}", params={"firewall": str(hidden["firewalls"][0]), "limit": 200})
        assert not (r.is_success and r.json()["items"]), path


def test_seeing_a_rule_above_is_not_managing_it(branch):
    """GLB rules apply to the branch firewalls, but they belong to a group above."""
    for name, status in (("GLB-DENY-ALL", 403), ("BR-INTERNET", 200)):
        rule = branch.get("/api/v1/firewall-rules", params={"q": name}).json()["items"][0]
        r = branch.put(
            f"/api/v1/firewall-rules/{rule['id']}/details", json={"owner": "me"},
            headers={"If-Match": str(rule["revision"])},
        )  # fmt: skip
        assert r.status_code == status, r.text
        assert status == 200 or r.json()["code"] == "outside_scope"


def test_a_parent_group_includes_what_is_below(limit, as_user):
    limit("Datacenters")
    c = as_user("branch-engineer")
    names = {r["name"] for r in c.get("/api/v1/firewall-rules", params={"limit": 200}).json()["items"]}
    assert {"PAY-USERS-TO-APP", "PAY-DR-REPLICATION", "DC-ALLOW-SYSLOG"} <= names
    assert not any(n.startswith("BR-") for n in names)
    assert c.get("/api/v1/me").json()["limited_to"] == ["Datacenters"]


def test_two_groups_add_up_and_all_firewalls_wins(limit, as_user):
    limit("Branches")
    limit("DMZ", group="dev-group-firewall-engineer")
    c = as_user("branch-engineer")
    names = {r["name"] for r in c.get("/api/v1/firewall-rules", params={"limit": 200}).json()["items"]}
    assert {"BR-INTERNET", "MAIL-IN"} <= names and "PAY-APP-TO-DB" not in names
    admin = as_user("platform-admin")
    row = next(r for r in admin.get("/api/v1/access").json()["rules"] if r["group_id"] == GROUP)
    body = {"name": "All", "group_id": GROUP, "all_firewalls": True}
    path = f"/api/v1/access/rules/{row['id']}"
    assert admin.put(path, json=body, headers={"If-Match": str(row["revision"])}).status_code == 200
    assert c.get("/api/v1/me").json()["limited_to"] is None  # at once, without a new sign-in


def test_no_rule_means_nothing_and_administrators_see_all(limit, as_user):
    limit("Branches")
    viewer = as_user("viewer")
    assert viewer.get("/api/v1/firewalls").json()["items"] == []
    assert viewer.get("/api/v1/firewall-rules").json()["items"] == []
    assert viewer.get("/api/v1/me").json()["limited_to"] == []
    admin = as_user("platform-admin")
    assert admin.get("/api/v1/firewalls/summary").json()["total"] > 10
    assert "Vera Viewer" in admin.get("/api/v1/access").json()["without_access"]


def test_removing_a_rule_takes_the_access_away_at_once(branch, as_user):
    admin = as_user("platform-admin")
    row = admin.get("/api/v1/access").json()["rules"][0]
    assert branch.get("/api/v1/firewalls").json()["items"]
    assert admin.delete(f"/api/v1/access/rules/{row['id']}").status_code == 200
    assert branch.get("/api/v1/firewalls").json()["items"] == []
    actions = [e["action"] for e in as_user("auditor").get("/api/v1/audit-events").json()["items"]]
    assert {"access.create", "access.delete", "setting.update"} <= set(actions)


def test_targets_of_a_rule_above_are_respected(limit, as_user, world, db, places):
    """A rule in a group above that is installed only on somebody else's firewall stays hidden."""
    shared = db.scalars(select(PolicyRule).where(PolicyRule.name == "GLB-ALLOW-NTP")).one()
    shared.targets, shared.target_negate = ["0079SIM00001"], False
    db.commit()
    limit("Branches")
    c = as_user("branch-engineer")
    assert c.get(f"/api/v1/firewall-rules/{shared.id}").status_code == 404
    shared.target_negate = True
    db.commit()
    assert c.get(f"/api/v1/firewall-rules/{shared.id}").status_code == 200
    assert "0079SIM00001" not in c.get(f"/api/v1/firewall-rules/{shared.id}").text


def test_adding_firewalls_needs_all_of_them(branch):
    r = branch.post(
        "/api/v1/firewalls", json={"device": {"hostname": "new-fw", "management_ip": "10.1.1.1"}, "metadata": {}}
    )
    assert r.status_code == 403 and r.json()["code"] == "outside_scope", r.text


def test_nobody_is_told_about_hidden_firewalls(branch, full, db, places):
    """Assignment and notifications follow the same limit."""
    people = {p["display_name"]: p["id"] for p in branch.get("/api/v1/findings/assignees").json()}
    me = people["Bruno Branch"]
    f = db.scalars(select(Finding).join(PolicyRule).where(PolicyRule.scope_id == places["DC-Mumbai"])).first()
    r = full["findings"].post(f"/api/v1/findings/{f.id}/assign", json={"user_id": me}, headers={"If-Match": "1"})
    assert r.status_code == 422 and "no access" in r.json()["detail"], r.text
    titles = [n.title for n in db.scalars(select(Notification).where(Notification.user_id == me))]
    assert not _leaks(" ".join(titles), {"MUM-DC-FW01"})


def test_background_jobs_see_everything(branch, db):
    with get_sessionmaker()() as other:
        assert other.scalar(select(func.count()).select_from(Firewall)) > 10
        assert other.scalar(select(func.count()).select_from(PolicyObject)) > 20


@pytest.mark.parametrize(
    ("change", "status"),
    [({"group_id": "x y"}, 422), ({"scope_ids": []}, 422),
     ({"scope_ids": ["00000000-0000-0000-0000-000000000000"]}, 422),
     ({"name": " "}, 422), ({}, 409)],
)  # fmt: skip
def test_bad_rules_are_refused(limit, as_user, places, change, status):
    limit("Branches")
    body = {"name": "x", "group_id": GROUP.upper(), "scope_ids": [str(places["DMZ"])]} | change
    assert as_user("platform-admin").post("/api/v1/access/rules", json=body).status_code == status


def test_only_administrators_manage_access(as_user):
    c = as_user("firewall-engineer")
    assert c.put("/api/v1/access", json={"limited": False}).status_code == 403
    # Nor through the general settings, where the switch has no input.
    admin = as_user("platform-admin")
    assert "access.limit_by_device_group" not in admin.get("/api/v1/settings").text
