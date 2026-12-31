"""Sign-in without Entra ID: password and authenticator app."""

import subprocess
import sys
from datetime import timedelta

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_sessionmaker, utcnow
from app.core.errors import AppError
from app.modules.identity import emergency
from app.modules.identity.infrastructure import EmergencyAccount, User, UserSession

URL = "/api/v1/auth/emergency"


@pytest.fixture
def switched_on(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "emergency_sign_in", True)
    return settings


@pytest.fixture
def account(owner_engine, switched_on):
    with Session(owner_engine) as db:
        password, secret = emergency.create(db, switched_on, "breakglass-1", "Asha Platform")
        db.commit()
    return {"username": "breakglass-1", "password": password, "secret": secret}


def code(secret, steps=0):
    return emergency.totp(secret, int(utcnow().timestamp()) // 30 + steps)


def body(a, **changes):
    return {"username": a["username"], "password": a["password"], "code": code(a["secret"])} | changes


def test_code_matches_rfc_6238():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # the RFC's test key
    assert [emergency.totp(secret, t // 30) for t in (59, 1111111109, 20000000000)] == ["287082", "081804", "353130"]


def test_sign_in_tells_every_administrator_and_is_recorded(browser, as_user, account):
    admin, other = as_user("platform-admin"), as_user("platform-admin-2")
    c = browser()
    done = c.post(URL, json=body(account))
    assert done.status_code == 204
    cookie = done.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie
    me = c.get("/api/v1/me").json()
    assert me["sign_in_method"] == "emergency" and me["roles"][0]["code"] == "platform_admin"
    for a in (admin, other):
        first = a.get("/api/v1/notifications").json()["items"][0]
        assert first["severity"] == "critical" and "Emergency sign-in" in first["title"]
    event = as_user("auditor").get("/api/v1/audit-events", params={"action": "auth.emergency"}).json()["items"][0]
    assert event["outcome"] == "success" and event["actor_label"] == "emergency:breakglass-1"
    assert c.post("/api/v1/auth/logout").json()["redirect_to"].startswith("/login")
    assert c.get("/api/v1/me").status_code == 401


def test_off_means_off(browser, account, monkeypatch):
    c = browser()
    assert c.post(URL, json=body(account)).status_code == 204
    assert c.get("/api/v1/auth/config").json()["emergency"] is True
    monkeypatch.setattr(get_settings(), "emergency_sign_in", False)
    assert c.get("/api/v1/me").status_code == 401  # the open session ends too
    assert c.post(URL, json=body(account)).status_code == 404
    assert c.get("/api/v1/auth/config").json()["emergency"] is False


def test_session_is_short(browser, account, db):
    browser().post(URL, json=body(account))
    s = db.scalars(select(UserSession)).one()
    assert s.method == "emergency" and s.expires_at - utcnow() <= timedelta(minutes=60)


def test_a_code_works_once(browser, account):
    good = body(account)
    assert browser().post(URL, json=good).status_code == 204
    assert browser().post(URL, json=good).json()["code"] == "emergency_failed"
    assert browser().post(URL, json=body(account, code=code(account["secret"], -1))).status_code == 401
    assert browser().post(URL, json=body(account, code=code(account["secret"], 1))).status_code == 204


def test_every_failure_looks_the_same(browser, account):
    tries = [
        body(account, password="wrong"), body(account, code="000000"), body(account, username="nobody"),
        body(account, code=code(account["secret"], -10)),
    ]  # fmt: skip
    answers = [browser().post(URL, json=t) for t in tries]
    assert {a.status_code for a in answers} == {401}
    assert len({(a.json()["code"], a.json()["detail"]) for a in answers}) == 1


def test_five_failures_lock_the_account(browser, as_user, account, db):
    admin = as_user("platform-admin")
    for _ in range(5):
        browser().post(URL, json=body(account, password="wrong"))
    assert browser().post(URL, json=body(account)).status_code == 401  # right, but locked
    assert "is locked" in admin.get("/api/v1/notifications").json()["items"][0]["title"]
    db.execute(update(EmergencyAccount).values(locked_until=utcnow() - timedelta(seconds=1)))
    db.commit()
    assert browser().post(URL, json=body(account)).status_code == 204


def test_failed_attempt_does_not_record_what_was_typed(browser, as_user, account):
    browser().post(URL, json=body(account, username="MyPassword!1"))
    assert "MyPassword" not in as_user("auditor").get("/api/v1/audit-events").text


def test_secrets_are_not_readable(browser, account, owner_engine, capfd):
    browser().post(URL, json=body(account))
    browser().post(URL, json=body(account, code="12345"))
    with owner_engine.connect() as c:
        stored = str(c.execute(text("SELECT * FROM emergency_accounts")).all())
        stored += str(c.execute(text("SELECT details FROM audit_logs")).all())
    logged = "".join(capfd.readouterr())
    for secret in (account["password"], account["secret"]):
        assert secret not in stored and secret not in logged


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE emergency_accounts SET password_hash = 'x'",
        "UPDATE emergency_accounts SET totp_secret = 'x'",
        "INSERT INTO emergency_accounts SELECT * FROM emergency_accounts",
        "DELETE FROM emergency_accounts",
    ],
)
def test_the_web_application_cannot_manage_accounts(account, sql):
    with get_sessionmaker()() as db, pytest.raises(ProgrammingError, match="permission denied"):
        db.execute(text(sql))


def test_accounts_cannot_be_changed_in_the_browser(as_user, account, db):
    admin = as_user("platform-admin")
    user = db.scalars(select(User).where(User.tenant_id == "emergency")).one()
    r = admin.patch(f"/api/v1/users/{user.id}", json={"is_active": False}, headers={"If-Match": "1"})
    assert r.json()["code"] == "emergency_account"
    seen = admin.get("/api/v1/emergency-accounts").json()
    assert seen["enabled"] and seen["accounts"][0]["username"] == "breakglass-1"


def test_fresh_check_in_an_emergency_session(browser, account, db, as_user):
    c = browser()
    c.post(URL, json=body(account))
    setting = {"json": {"value": "x"}, "headers": {"If-Match": "1"}}
    assert c.put("/api/v1/settings/ui.announcement", **setting).status_code == 200
    db.execute(update(UserSession).values(mfa_at=utcnow() - timedelta(minutes=16)))
    db.commit()
    assert c.put("/api/v1/settings/ui.announcement", **setting).json()["code"] == "mfa_required"
    assert c.get("/api/v1/auth/step-up").headers["location"] == "/confirmed?error=mfa_emergency"
    proof = {"password": account["password"], "code": code(account["secret"], 1)}
    assert c.post(f"{URL}/confirm", json=proof | {"password": "wrong"}).status_code == 422
    assert c.post(f"{URL}/confirm", json=proof).status_code == 204
    setting["headers"]["If-Match"] = "2"
    assert c.put("/api/v1/settings/ui.announcement", **setting).status_code == 200
    # An Entra session cannot use this way.
    assert as_user("platform-admin").post(f"{URL}/confirm", json=proof).status_code == 404


def test_rules_for_accounts(owner_engine, switched_on, account):
    with Session(owner_engine) as db:
        with pytest.raises(AppError, match="exists"):
            emergency.create(db, switched_on, "Breakglass-1", "Again")
        with pytest.raises(AppError, match="3 to 50"):
            emergency.create(db, switched_on, "a b", "Bad")
        emergency.create(db, switched_on, "breakglass-2", "Vikram")
        with pytest.raises(AppError, match="already 2"):
            emergency.create(db, switched_on, "breakglass-3", "Third")


def test_reset_and_remove(browser, owner_engine, switched_on, account):
    with Session(owner_engine) as db:
        password, secret = emergency.reset(db, switched_on, "breakglass-1")
        db.commit()
    assert browser().post(URL, json=body(account)).status_code == 401
    c = browser()
    assert c.post(URL, json=body({"username": "breakglass-1", "password": password, "secret": secret})).is_success
    with Session(owner_engine) as db:
        emergency.remove(db, "breakglass-1")
        db.commit()
    assert c.get("/api/v1/me").status_code == 401
    with Session(owner_engine) as db, pytest.raises(AppError, match="no emergency account"):
        emergency.reset(db, switched_on, "breakglass-1")


def test_command_line(owner_engine):
    def cli(*args):
        return subprocess.run([sys.executable, "-m", "app.cli", *args], capture_output=True, text=True)

    made = cli("emergency-create", "breakglass-9", "Asha")
    assert made.returncode == 0 and "otpauth://totp/" in made.stdout, made.stderr
    again = cli("emergency-create", "breakglass-9", "Asha")
    assert again.returncode == 1 and "emergency-reset" in again.stdout
    assert cli("emergency-reset", "breakglass-9").returncode == 0
    assert cli("emergency-remove", "breakglass-9").returncode == 0
    assert cli("verify-audit").returncode == 0
