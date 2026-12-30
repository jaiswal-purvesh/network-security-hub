def _id(client, email):
    return client.get("/api/v1/users", params={"q": email}).json()["items"][0]["id"]


def test_roles_change_takes_effect_and_notifies(as_user):
    admin, viewer = as_user("platform-admin"), as_user("viewer")
    uid = _id(admin, "viewer@")
    r = admin.put(f"/api/v1/users/{uid}/roles", json={"roles": ["auditor"]})
    assert {(x["role"], x["source"]) for x in r.json()["roles"]} == {("viewer", "entra"), ("auditor", "manual")}
    assert viewer.get("/api/v1/audit-events").status_code == 200  # same session, new right
    assert viewer.get("/api/v1/notifications").json()["items"][0]["title"] == "Your roles changed"
    admin.put(f"/api/v1/users/{uid}/roles", json={"roles": []})
    assert viewer.get("/api/v1/audit-events").status_code == 403


def test_nobody_changes_their_own_access(as_user):
    admin = as_user("platform-admin")
    uid = _id(admin, "platform-admin@")
    assert admin.put(f"/api/v1/users/{uid}/roles", json={"roles": ["change_approver"]}).json()["code"] == "own_account"
    assert admin.patch(f"/api/v1/users/{uid}", json={"is_active": False}).json()["code"] == "own_account"


def test_disable_ends_sessions_and_blocks_sign_in(as_user, browser, provider):
    from tests.conftest import sign_in

    admin, viewer = as_user("platform-admin"), as_user("viewer")
    uid = _id(admin, "viewer@")
    assert admin.patch(f"/api/v1/users/{uid}", json={"is_active": False}).json()["is_active"] is False
    assert viewer.get("/api/v1/me").status_code == 401
    assert "account_disabled" in sign_in(browser(), provider, "viewer").headers["location"]


def test_last_admin_cannot_be_removed(as_user, monkeypatch):
    # B is an admin only through a manual grant. A signs in again without the admin group, so B is the last.
    import idp

    a = as_user("platform-admin")
    as_user("viewer")
    a.put(f"/api/v1/users/{_id(a, 'viewer@')}/roles", json={"roles": ["platform_admin"]})
    second = as_user("platform-admin-2")
    monkeypatch.setitem(idp.USERS, "platform-admin", ("Asha", ["dev-group-viewer"]))
    as_user("platform-admin")
    monkeypatch.setitem(idp.USERS, "platform-admin-2", ("Vikram", ["dev-group-viewer"]))
    uid = _id(second, "viewer@")
    # While `second` still acts, take its own admin role away at the source.
    from sqlalchemy import select

    from app.core.db import get_sessionmaker
    from app.modules.identity import application as identity
    from app.modules.identity.domain import Principal
    from app.modules.identity.infrastructure import User

    as_user("platform-admin-2")
    with get_sessionmaker()() as db:
        actor = db.scalar(select(User).where(User.subject == "platform-admin-2"))
        principal = Principal(actor.id, actor.id, actor.email, "x", (), frozenset())
        import uuid

        import pytest

        from app.core.errors import Conflict

        with pytest.raises(Conflict):
            identity.set_manual_roles(db, principal, uuid.UUID(uid), [])
        db.rollback()
        with pytest.raises(Conflict):
            identity.set_active(db, principal, uuid.UUID(uid), False)


def test_unknown_role_and_user(as_user):
    admin = as_user("platform-admin")
    as_user("viewer")
    uid = _id(admin, "viewer@")
    assert admin.put(f"/api/v1/users/{uid}/roles", json={"roles": ["root"]}).status_code == 422
    assert admin.get("/api/v1/users/00000000-0000-0000-0000-000000000000").status_code == 404


def test_sign_out_everywhere(as_user):
    admin, one, two = as_user("platform-admin"), as_user("viewer"), as_user("viewer")
    r = admin.post(f"/api/v1/users/{_id(admin, 'viewer@')}/revoke-sessions")
    assert r.json() == {"sessions_ended": 2}
    assert one.get("/api/v1/me").status_code == two.get("/api/v1/me").status_code == 401
