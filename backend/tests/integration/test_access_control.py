"""Every route against every role. A route without a declared rule fails the build."""

import re

import pytest
from fastapi.routing import APIRoute

from app.modules.identity.dependencies import RequirePermission, current_user
from app.modules.identity.domain import ROLES

PUBLIC = {
    ("GET", "/api/v1/auth/config"), ("GET", "/api/v1/auth/login"), ("GET", "/api/v1/auth/callback"),
    ("POST", "/api/v1/auth/emergency"),
    ("GET", "/health/live"), ("GET", "/health/ready"),
}  # fmt: skip
SIGNED_IN_ONLY = {
    ("GET", "/api/v1/me"), ("GET", "/api/v1/auth/step-up"), ("POST", "/api/v1/auth/emergency/confirm"),
    ("POST", "/api/v1/auth/logout"), ("GET", "/api/v1/dashboard/summary"),
    ("GET", "/api/v1/search"), ("GET", "/api/v1/announcement"), ("GET", "/api/v1/notifications"),
    ("GET", "/api/v1/notifications/unread-count"), ("POST", "/api/v1/notifications/read-all"),
    ("POST", "/api/v1/notifications/{notification_id}/read"),
}  # fmt: skip
NOWHERE = "00000000-0000-0000-0000-000000000000"


def _calls(dependant):
    for d in dependant.dependencies:
        yield d.call
        yield from _calls(d)


def _routes():
    """(method, full path, permission or None, needs sign-in) for every route the app serves."""
    from app.main import V1_ROUTERS
    from app.modules.system.api import health_router

    for prefix, routers in (("/api/v1", V1_ROUTERS), ("", (health_router,))):
        for router in routers:
            for r in router.routes:
                assert isinstance(r, APIRoute), r
                calls = list(_calls(r.dependant))
                needs = next((c.permission for c in calls if isinstance(c, RequirePermission)), None)
                for m in r.methods:
                    yield m, prefix + r.path, needs, current_user in calls


ROUTES = sorted(_routes(), key=lambda r: (r[1], r[0]))
GUARDED = [r for r in ROUTES if r[2]]


def test_route_list_matches_the_published_api(api):
    published = {(m.upper(), p) for p, ops in api.openapi()["paths"].items() for m in ops}
    assert published == {(m, p) for m, p, _, _ in ROUTES}


@pytest.mark.parametrize(("method", "path", "needs", "signed_in"), ROUTES)
def test_every_route_declares_its_rule(method, path, needs, signed_in):
    key = (method, path)
    if key in PUBLIC:
        assert not signed_in
    elif key in SIGNED_IN_ONLY:
        assert signed_in and needs is None
    else:
        assert needs, f"{method} {path} has no permission"


def _call(client, method, path):
    return client.request(method, re.sub(r"\{[^}]+\}", NOWHERE, path))


def test_nothing_private_answers_without_sign_in(browser):
    c = browser()
    for method, path, _, signed_in in ROUTES:
        if signed_in:
            assert _call(c, method, path).status_code == 401, f"{method} {path}"


@pytest.mark.parametrize("role", ROLES, ids=lambda r: r.code)
def test_role_gets_exactly_what_it_should(as_user, role):
    c = as_user(role.code.replace("_", "-"))
    for method, path, needs, _ in GUARDED:
        status = _call(c, method, path).status_code
        if needs in role.permissions:
            assert status not in (401, 403), f"{role.code} should reach {method} {path}, got {status}"
        else:
            assert status == 403, f"{role.code} must not reach {method} {path}, got {status}"


def test_refused_access_is_recorded(as_user):
    as_user("viewer").get("/api/v1/users")
    event = as_user("auditor").get("/api/v1/audit-events", params={"action": "access.denied"}).json()["items"][0]
    assert event["actor_label"] == "viewer@dev.example" and event["details"]["needs"] == "user:view"


def test_changes_need_our_header_and_origin(as_user):
    c = as_user("viewer")
    url = "/api/v1/notifications/read-all"
    assert c.post(url, headers={"X-Requested-With": ""}).json()["code"] == "csrf_failed"
    assert c.post(url, headers={"Origin": "https://evil.example"}).json()["code"] == "csrf_failed"
    assert c.post(url, headers={"Origin": "http://localhost:18080"}).status_code == 200
