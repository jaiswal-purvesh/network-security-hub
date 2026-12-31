"""Sensitive actions need a multi-factor check from the last few minutes."""

import re
import time
from datetime import timedelta

import idp
import pytest
from sqlalchemy import select, update

from app.core.db import utcnow
from app.modules.identity.domain import FRESH_MFA
from app.modules.identity.infrastructure import UserSession
from tests.conftest import confirm
from tests.integration.test_access_control import GUARDED, NOWHERE

SENSITIVE = [(m, p, n) for m, p, n, _ in GUARDED if n in FRESH_MFA and m != "GET"]
PERSON = dict.fromkeys(FRESH_MFA, "platform-admin") | {
    "exception:approve": "change-approver",
    "change:approve": "change-approver",
    "change:decide": "viewer",
    "change:implement": "firewall-engineer",
    "change:release": "firewall-engineer",
}


def test_the_list_holds_what_was_agreed():
    paths = {p.removeprefix("/api/v1") for _, p, _ in SENSITIVE}
    assert paths >= {
        "/users/{user_id}", "/users/{user_id}/roles", "/users/{user_id}/revoke-sessions", "/access",
        "/access/rules", "/integrations", "/integrations/{integration_id}", "/settings/{key}",
        "/assessment/checks/{code}", "/findings/{finding_id}/exception/decision",
    }  # fmt: skip


@pytest.mark.parametrize(("method", "path", "needs"), SENSITIVE)
def test_no_sensitive_route_answers_without_a_fresh_check(as_user, method, path, needs):
    c = as_user(PERSON[needs], fresh=False)
    url = re.sub(r"\{[^}]+\}", NOWHERE, path)
    assert c.request(method, url).json()["code"] == "mfa_required"


def _announce(c):
    version = next(s for s in c.get("/api/v1/settings").json() if s["key"] == "ui.announcement")["version"]
    return c.put("/api/v1/settings/ui.announcement", json={"value": "Hello"}, headers={"If-Match": str(version)})


def test_check_opens_the_action_and_expires(as_user, provider, db):
    c = as_user("platform-admin", fresh=False)
    assert _announce(c).status_code == 403
    assert confirm(c, provider, "platform-admin").headers["location"] == "/confirmed"
    assert _announce(c).status_code == 200
    db.execute(update(UserSession).values(mfa_at=utcnow() - timedelta(minutes=16)))
    db.commit()
    assert _announce(c).json()["code"] == "mfa_required"
    actions = [e["action"] for e in as_user("auditor").get("/api/v1/audit-events").json()["items"]]
    assert "auth.mfa_confirm" in actions


def test_somebody_else_cannot_confirm(as_user, provider):
    c = as_user("platform-admin", fresh=False)
    done = confirm(c, provider, "platform-admin-2")
    assert done.headers["location"] == "/confirmed?error=mfa_other_account"
    assert "nsh_session" not in done.headers.get("set-cookie", "")
    assert _announce(c).json()["code"] == "mfa_required"
    assert c.get("/api/v1/me").json()["email"] == "platform-admin@dev.example"


@pytest.mark.parametrize("proof", [{"acrs": ""}, {"acrs": "c2"}])
def test_an_ordinary_sign_in_is_no_proof(as_user, provider, proof):
    c = as_user("platform-admin", fresh=False)
    assert confirm(c, provider, "platform-admin", **proof).headers["location"] == "/confirmed?error=mfa_not_proven"
    assert _announce(c).status_code == 403


@pytest.mark.parametrize(
    "auth_time", [lambda: int(time.time()) - 3600, lambda: int(time.time()) + 3600, lambda: None, lambda: "now"]
)
def test_an_old_or_missing_time_is_no_proof(as_user, provider, monkeypatch, auth_time):
    real = idp.sign
    monkeypatch.setattr(idp, "sign", lambda *a, **k: real(*a, **(k | {"auth_time": auth_time()} if k else k)))
    c = as_user("platform-admin", fresh=False)
    assert "mfa_not_proven" in confirm(c, provider, "platform-admin").headers["location"]


def test_check_of_one_session_does_not_count_for_another(as_user, provider, db):
    first = as_user("platform-admin")
    second = as_user("platform-admin", fresh=False)
    assert _announce(first).status_code == 200
    assert _announce(second).status_code == 403
    # The answer of the provider for the first session, opened in the second one.
    from urllib.parse import parse_qs, urlsplit

    start = first.get("/api/v1/auth/step-up")
    q = {k: v[0] for k, v in parse_qs(urlsplit(start.headers["location"]).query).items()}
    form = {"user": "platform-admin", "acrs": "c1"} | {k: q[k] for k in ("state", "nonce", "code_challenge")}
    back = provider.post("/authorize", data=form).headers["location"]
    second.cookies.set("nsh_signin", first.cookies.get("nsh_signin"), path="/api/v1/auth")
    assert second.get(back).headers["location"] == "/confirmed?error=sign_in_expired"
    assert len(db.scalars(select(UserSession).where(UserSession.mfa_at.is_not(None))).all()) == 1


def test_step_up_needs_a_session(browser):
    assert browser().get("/api/v1/auth/step-up").status_code == 401
