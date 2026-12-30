from datetime import timedelta

import idp
import pytest
from joserfc import jwt
from joserfc.jwk import RSAKey
from sqlalchemy import select, update

from app.core.config import get_settings
from app.core.db import utcnow
from app.core.oidc import OidcClient, SignInRejected
from app.modules.identity.infrastructure import User, UserSession
from tests.conftest import sign_in


def test_full_sign_in_and_out(browser, provider, db):
    c = browser()
    done = sign_in(c, provider, "platform-admin", return_to="/administration/users")
    assert done.headers["location"] == "/administration/users"
    cookie = done.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie
    me = c.get("/api/v1/me").json()
    assert me["email"] == "platform-admin@dev.example"
    assert [r["code"] for r in me["roles"]] == ["platform_admin"]

    token = c.cookies["nsh_session"]
    assert db.scalar(select(UserSession).where(UserSession.token_hash == token)) is None  # stored hashed

    out = c.post("/api/v1/auth/logout")
    assert out.status_code == 200 and out.json()["redirect_to"].startswith(idp.ISSUER)
    stolen = browser()
    stolen.cookies.set("nsh_session", token)
    assert stolen.get("/api/v1/me").status_code == 401  # ended on the server, not just forgotten


def test_user_without_role_is_refused_and_recorded(browser, provider, as_user):
    c = browser()
    assert sign_in(c, provider, "no-role").headers["location"] == "/login?error=no_role"
    assert c.get("/api/v1/me").status_code == 401
    events = as_user("auditor").get("/api/v1/audit-events", params={"outcome": "denied"}).json()["items"]
    assert events[0]["details"]["reason"] == "no_role"


def test_callback_needs_the_browser_that_started(browser, provider):
    victim, attacker = browser(), browser()
    start = attacker.get("/api/v1/auth/login")
    state = start.headers["location"].split("state=")[1].split("&")[0]
    r = victim.get("/api/v1/auth/callback", params={"code": "x", "state": state})
    assert r.headers["location"] == "/login?error=sign_in_expired"
    r = attacker.get("/api/v1/auth/callback", params={"code": "x", "state": "wrong"})
    assert r.headers["location"] == "/login?error=sign_in_expired"
    r = attacker.get("/api/v1/auth/callback", params={"code": "forged", "state": state})
    assert r.headers["location"] == "/login?error=sign_in_expired" or "rejected" in r.headers["location"]


@pytest.mark.parametrize("field", ["last_seen_at", "expires_at"])
def test_session_ends_when_idle_or_too_old(as_user, db, field):
    c = as_user("viewer")
    assert c.get("/api/v1/me").status_code == 200
    db.execute(update(UserSession).values({field: utcnow() - timedelta(minutes=31)}))
    db.commit()
    assert c.get("/api/v1/me").json()["code"] == "session_ended"


def test_disabled_user_loses_access_at_once(as_user, db):
    c = as_user("viewer")
    db.execute(update(User).values(is_active=False))
    db.commit()
    assert c.get("/api/v1/me").status_code == 401


def test_removed_group_removes_the_role_at_next_sign_in(as_user, browser, provider, monkeypatch):
    as_user("auditor")
    monkeypatch.setitem(idp.USERS, "auditor", ("Anita Auditor", ["dev-group-viewer"]))
    c = as_user("auditor")
    assert [r["code"] for r in c.get("/api/v1/me").json()["roles"]] == ["viewer"]
    monkeypatch.setitem(idp.USERS, "auditor", ("Anita Auditor", []))
    assert "no_role" in sign_in(browser(), provider, "auditor").headers["location"]
    assert c.get("/api/v1/me").json()["roles"] == []  # the older session lost it too


# -- token validation, attacked directly


@pytest.fixture
def oidc(provider):
    return OidcClient(get_settings(), http=provider)


def test_valid_token_passes(oidc):
    assert oidc._validate(idp.sign("u", "U", [], "n1"), "n1")["sub"] == "u"


@pytest.mark.parametrize(
    ("nonce", "overrides"),
    [
        ("other", {}),
        ("n1", {"aud": "another-app"}),
        ("n1", {"iss": "https://evil.example"}),
        ("n1", {"exp": 1}),
    ],
)
def test_wrong_claims_are_rejected(oidc, nonce, overrides):
    with pytest.raises(SignInRejected):
        oidc._validate(idp.sign("u", "U", [], "n1", **overrides), nonce)


def test_forged_and_unsigned_tokens_are_rejected(oidc):
    claims = {"iss": idp.ISSUER, "aud": "nsh-dev", "exp": 9999999999, "nonce": "n1", "sub": "u"}
    other = RSAKey.generate_key(2048, {"kid": idp.KEY.kid}, private=True)
    with pytest.raises(SignInRejected):
        oidc._validate(jwt.encode({"alg": "RS256", "kid": idp.KEY.kid}, claims, other), "n1")
    head = "eyJhbGciOiJub25lIn0"  # {"alg":"none"}
    body = idp.sign("u", "U", [], "n1").split(".")[1]
    with pytest.raises(SignInRejected):
        oidc._validate(f"{head}.{body}.", "n1")


def test_too_many_groups_is_refused_not_ignored(oidc):
    with pytest.raises(SignInRejected) as e:
        oidc._identity({"oid": "u", "email": "a@b.c", "_claim_names": {"groups": "src1"}})
    assert e.value.code == "groups_overage"
