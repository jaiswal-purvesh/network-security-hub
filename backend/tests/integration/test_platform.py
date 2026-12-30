import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.core.db import get_sessionmaker
from app.modules.audit import application as audit
from app.modules.jobs import application as jobs

PANORAMA = {
    "name": "Panorama HQ",
    "type": "panorama",
    "base_url": "https://panorama.example.com/",
    "credential": {"vault_name": "kv-nsh-test", "secret_name": "panorama-read"},
}


# -- audit


def test_chain_is_valid_after_normal_use(as_user):
    c = as_user("platform-admin")
    c.post("/api/v1/integrations", json=PANORAMA)
    r = c.post("/api/v1/audit-events/verify").json()
    assert r["valid"] and r["checked"] >= 2


def test_application_account_cannot_rewrite_history(as_user, db):
    as_user("viewer")
    for sql in (
        "UPDATE audit_logs SET action='x'",
        "DELETE FROM audit_logs",
        "TRUNCATE audit_logs",
        "ALTER TABLE audit_logs DISABLE TRIGGER ALL",
        "INSERT INTO role_permissions SELECT id, id FROM roles",
    ):
        with pytest.raises(DBAPIError):
            db.execute(text(sql))
        db.rollback()


def test_even_the_owner_is_stopped_by_the_trigger(as_user, owner_engine):
    as_user("viewer")
    with pytest.raises(DBAPIError, match="append-only"), owner_engine.begin() as c:
        c.execute(text("DELETE FROM audit_logs"))


@pytest.mark.parametrize(
    ("sql", "reason"),
    [
        ("UPDATE audit_logs SET actor_label='someone else' WHERE seq=2", "altered"),
        ("DELETE FROM audit_logs WHERE seq=2", "missing"),
    ],
)
def test_tampering_is_detected_and_admins_are_told(as_user, owner_engine, queued, sql, reason):
    c = as_user("platform-admin")
    for _ in range(3):
        c.post("/api/v1/audit-events/verify")
    with owner_engine.begin() as conn:
        conn.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_no_change"))
        conn.execute(text(sql))
        conn.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER audit_logs_no_change"))
    c.post("/api/v1/jobs", json={"job_type": "platform.audit_verify"})
    with get_sessionmaker()() as db:
        jobs.run(db, queued[0])
    job = c.get(f"/api/v1/jobs/{queued[0]}").json()
    assert job["status"] == "failed" and reason in job["error"]
    top = c.get("/api/v1/notifications").json()["items"][0]
    assert top["severity"] == "critical"


def test_parallel_writers_keep_one_chain(db):
    from concurrent.futures import ThreadPoolExecutor

    def write(n):
        with get_sessionmaker()() as s:
            audit.record(s, action="test.parallel", actor_id=None, actor_label=str(n))
            s.commit()

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(write, range(40)))
    result = audit.verify(db)
    assert result.valid and result.checked == 40


def test_audit_details_never_hold_secrets(db):
    row = audit.record(db, action="t", actor_id=None, actor_label="t", details={"api_key": "abc", "ok": 1})
    assert row.details == {"api_key": "[redacted]", "ok": 1}


# -- integrations


def test_integration_life_cycle(as_user):
    c = as_user("platform-admin")
    made = c.post("/api/v1/integrations", json=PANORAMA)
    body = made.json()
    assert made.status_code == 201
    assert body["base_url"] == "https://panorama.example.com"
    assert (body["status"], body["verification"], body["connector_available"]) == ("not_connected", "unverified", True)
    url = f"/api/v1/integrations/{body['id']}"
    edit = {"name": "Panorama DC", "base_url": "https://panorama2.example.com", "enabled": False}
    assert c.put(url, json=edit).status_code == 428
    changed = c.put(url, json=edit, headers={"If-Match": f'"{body["version"]}"'})
    assert changed.status_code == 200, changed.text
    assert changed.json()["status"] == "disabled" and changed.json()["credentials"] == []
    assert changed.json()["version"] > body["version"]
    assert c.put(url, json=edit, headers={"If-Match": f'"{body["version"]}"'}).status_code == 412
    assert c.delete(url).status_code == 204
    assert c.get(url).status_code == 404


def test_changing_only_the_credential_moves_the_version(as_user):
    c = as_user("platform-admin")
    one = c.post("/api/v1/integrations", json=PANORAMA).json()
    edit = {k: one[k] for k in ("name", "base_url")} | {
        "credential": {"vault_name": "kv-nsh-test", "secret_name": "rotated"}
    }
    two = c.put(f"/api/v1/integrations/{one['id']}", json=edit, headers={"If-Match": str(one["version"])}).json()
    assert two["version"] > one["version"] and two["credentials"][0]["secret_name"] == "rotated"


def test_integration_input_is_checked(as_user):
    c = as_user("platform-admin")
    c.post("/api/v1/integrations", json=PANORAMA)
    assert c.post("/api/v1/integrations", json=PANORAMA | {"name": "panorama hq"}).json()["code"] == "name_taken"
    leaked = {"vault_name": "kv-nsh-test", "secret_name": "a", "secret_value": "hunter2"}
    for bad in (
        {"base_url": "https://127.0.0.1"},
        {"base_url": None},
        {"type": "fortinet"},
        {"password": "x"},
        {"credential": leaked},
    ):
        r = c.post("/api/v1/integrations", json=PANORAMA | {"name": "Other"} | bad)
        assert r.status_code == 422, bad
        assert "hunter2" not in r.text


# -- jobs


def test_job_runs_once_and_reports(as_user, queued):
    c = as_user("platform-admin")
    r = c.post("/api/v1/jobs", json={"job_type": "platform.cleanup"})
    assert r.status_code == 202 and r.json()["status"] == "queued"
    assert c.post("/api/v1/jobs", json={"job_type": "platform.cleanup"}).json()["code"] == "job_active"
    with get_sessionmaker()() as db:
        jobs.run(db, queued[0])
        jobs.run(db, queued[0])  # delivered twice: the second one does nothing
    job = c.get(f"/api/v1/jobs/{queued[0]}").json()
    assert job["status"] == "succeeded" and job["result"] == {
        "sessions": 0,
        "notifications": 0,
        "health_samples": 0,
        "jobs": 0,
        "rule_history": 0,
        "policy_snapshots": 0,
    }


def test_unreachable_queue_is_reported(api, as_user):
    from app.modules.jobs.api import get_enqueue

    def broken(_):
        raise ConnectionError

    c = as_user("platform-admin")
    api.dependency_overrides[get_enqueue] = lambda: broken
    assert c.post("/api/v1/jobs", json={"job_type": "platform.cleanup"}).status_code == 503
    assert c.get("/api/v1/jobs").json()["items"][0]["status"] == "failed"


# -- settings, search, dashboard, notifications


def test_setting_change(as_user):
    admin, viewer = as_user("platform-admin"), as_user("viewer")
    url = "/api/v1/settings/ui.announcement"
    r = admin.put(url, json={"value": "  Maintenance on Sunday "}, headers={"If-Match": "1"})
    assert r.json()["value"] == "Maintenance on Sunday" and r.json()["version"] == 2
    assert viewer.get("/api/v1/announcement").json() == {"text": "Maintenance on Sunday"}
    assert admin.put(url, json={"value": "x"}, headers={"If-Match": "1"}).status_code == 412
    days = "/api/v1/settings/retention.notifications_days"
    for bad in (1, "90", True):
        assert admin.put(days, json={"value": bad}, headers={"If-Match": "1"}).status_code == 422, bad


def test_search_shows_only_what_the_user_may_see(as_user):
    admin, viewer = as_user("platform-admin"), as_user("viewer")
    admin.post("/api/v1/integrations", json=PANORAMA)
    assert {h["kind"] for h in admin.get("/api/v1/search", params={"q": "vi"}).json()["hits"]} >= {"user", "role"}
    assert admin.get("/api/v1/search", params={"q": "panorama"}).json()["hits"][0]["kind"] == "integration"
    assert viewer.get("/api/v1/search", params={"q": "panorama"}).json()["hits"] == []
    assert admin.get("/api/v1/search", params={"q": "%%"}).json()["hits"] == []  # not a wildcard


def test_dashboard_hides_what_the_user_may_not_see(as_user):
    full = as_user("platform-admin").get("/api/v1/dashboard/summary").json()
    assert full["users"]["total"] == 1 and full["integrations"]["connected"] == 0
    less = as_user("viewer").get("/api/v1/dashboard/summary").json()
    assert [less[k] for k in ("integrations", "users", "recent_activity", "recent_jobs")] == [None] * 4


def test_notifications_belong_to_one_user(as_user):
    a, b = as_user("viewer"), as_user("auditor")
    mine = a.get("/api/v1/notifications").json()["items"][0]["id"]
    assert b.post(f"/api/v1/notifications/{mine}/read").status_code == 404
    assert a.get("/api/v1/notifications/unread-count").json() == {"unread": 1}
    assert a.post(f"/api/v1/notifications/{mine}/read").json()["read_at"]
    assert a.get("/api/v1/notifications/unread-count").json() == {"unread": 0}


def test_pages_cover_every_row_once(as_user, db):
    for n in range(7):
        audit.record(db, action="test.page", actor_id=None, actor_label=str(n))
    db.commit()
    c, seen, cursor = as_user("auditor"), [], None
    while True:
        params = {"limit": 3, "action": "test.page"} | ({"cursor": cursor} if cursor else {})
        page = c.get("/api/v1/audit-events", params=params).json()
        seen += [i["actor_label"] for i in page["items"]]
        if not (cursor := page["next_cursor"]):
            break
    assert seen == ["6", "5", "4", "3", "2", "1", "0"]
    assert c.get("/api/v1/audit-events", params={"cursor": "junk"}).json()["code"] == "invalid_cursor"


# -- errors and health


def test_errors_share_one_format(api, as_user, browser):
    @api.get("/api/v1/boom")
    def boom():
        raise RuntimeError("secret detail")

    c = browser()
    r = c.get("/api/v1/boom")
    assert r.status_code == 500 and "secret detail" not in r.text
    assert r.headers["content-type"] == "application/problem+json"
    assert r.json()["request_id"] == r.headers["x-request-id"]
    r = c.get("/api/v1/nothing", headers={"X-Request-ID": "abc-12345"})
    assert r.json()["request_id"] == r.headers["x-request-id"] == "abc-12345"
    r = as_user("platform-admin").post("/api/v1/integrations", json={"name": "x", "type": "panorama"})
    assert r.json()["errors"][0]["field"] == "name"


def test_database_outage_is_a_503(api, browser):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from app.core.db import get_db

    def down():
        with Session(create_engine("postgresql+psycopg://x@127.0.0.1:1/x")) as s:
            yield s

    api.dependency_overrides[get_db] = down
    c = browser()
    c.cookies.set("nsh_session", "anything")
    r = c.get("/api/v1/me")
    assert r.status_code == 503 and r.json()["request_id"]


def test_health(browser):
    assert browser().get("/health/live").json() == {"status": "ok"}
    r = browser().get("/health/ready")
    assert r.status_code == 200 and r.json()["checks"] == {"database": True, "migrations": True, "queue": True}


def test_models_and_migrations_agree(owner_engine):
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    from app.core.db import Base

    with owner_engine.connect() as conn:
        assert compare_metadata(MigrationContext.configure(conn), Base.metadata) == []
