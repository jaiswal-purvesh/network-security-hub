"""Tests run against a real PostgreSQL. The identity provider is the project's own simulator."""

import os
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "simulators" / "oidc"), str(ROOT / "simulators" / "panos")]

BASE = "http://localhost:18080"
os.environ.update(
    {
        "NSH_ENVIRONMENT": "test",
        "NSH_SESSION_SECRET": "test-secret-test-secret-test-secret-00",
        "NSH_PUBLIC_BASE_URL": BASE,
        "NSH_DATABASE_URL": os.environ.get(
            "NSH_TEST_DATABASE_URL", "postgresql+psycopg://nsh_app:nsh_app@localhost:5432/nsh_test"
        ),
        "NSH_MIGRATION_DATABASE_URL": os.environ.get(
            "NSH_TEST_MIGRATION_DATABASE_URL", "postgresql+psycopg://nsh_owner:nsh_owner@localhost:5432/nsh_test"
        ),
        "NSH_REDIS_URL": os.environ.get("NSH_TEST_REDIS_URL", "redis://localhost:6379/9"),
        "NSH_SIMULATOR_URL": "http://panos-sim:8080",
        "NSH_EMERGENCY_KEY": "test-emergency-key-test-emergency-key-00",
        "NSH_OIDC_PROVIDER": "dev",
        "NSH_OIDC_CLIENT_ID": "nsh-dev",
        "NSH_OIDC_CLIENT_SECRET": "nsh-dev-secret",
        "NSH_OIDC_ROLE_MAP": '{"dev-group-platform-admin":"platform_admin",'
        '"dev-group-firewall-engineer":"firewall_engineer","dev-group-change-approver":"change_approver",'
        '"dev-group-security-analyst":"security_analyst","dev-group-auditor":"auditor",'
        '"dev-group-viewer":"viewer"}',
    }
)

import idp  # noqa: E402
import panos_sim  # noqa: E402
import snow_sim  # noqa: E402
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.core.db import get_sessionmaker  # noqa: E402
from app.core.oidc import OidcClient  # noqa: E402
from app.main import create_app  # noqa: E402
from app.modules.changes.api import get_enqueue_change  # noqa: E402
from app.modules.changes.application import seed as seed_changes  # noqa: E402
from app.modules.identity.api import get_oidc  # noqa: E402
from app.modules.identity.application import seed_roles  # noqa: E402
from app.modules.jobs.api import get_enqueue  # noqa: E402
from app.modules.settings.application import seed as seed_settings  # noqa: E402

_url = os.environ["NSH_DATABASE_URL"].rsplit("/", 1)[-1]
if not _url.endswith("_test"):
    raise SystemExit("Refusing to run: the tests empty the database, and its name does not end in _test.")


@pytest.fixture(scope="session")
def owner_engine():
    engine = create_engine(os.environ["NSH_MIGRATION_DATABASE_URL"])
    with engine.begin() as c:
        c.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    command.upgrade(Config(str(ROOT / "backend" / "alembic.ini")), "head")
    yield engine
    engine.dispose()


@pytest.fixture(autouse=True)
def clean(request, owner_engine) -> None:
    if "unit" in request.node.path.parts:
        return
    with owner_engine.begin() as c:
        c.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_no_change"))
        c.execute(
            text(
                "TRUNCATE audit_logs, users, user_roles, user_sessions, integrations, "
                "integration_credentials_references, notifications, sync_jobs, system_settings, "
                "firewalls, scopes, firewall_scopes, health_samples, policy_rules, policy_objects, "
                "policy_templates, policy_snapshots, policy_rule_events, policy_rule_usage, "
                "business_applications, change_stage_settings, change_requests, change_stages, change_events, "
                "change_deployments, change_steps, "
                "network_segments, firewall_networks, network_standards, rule_validations, "
                "tickets, ticket_rules, ticket_events, ticket_comments, ticket_field_maps, "
                "rule_usage_states, emergency_accounts, "
                "access_rules, access_rule_scopes, assessment_checks, assessment_runs, findings, finding_events "
                "RESTART IDENTITY CASCADE"
            )
        )
        c.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER audit_logs_no_change"))
    with Session(owner_engine) as s:
        seed_roles(s)
        seed_settings(s)
        seed_changes(s)
        s.commit()


@pytest.fixture
def db() -> Iterator[Session]:
    with get_sessionmaker()() as s:
        yield s


@pytest.fixture(scope="session")
def provider() -> TestClient:
    return TestClient(idp.app, base_url=idp.ISSUER, follow_redirects=False)


@pytest.fixture
def queued() -> list:
    return []


@pytest.fixture
def handed_over() -> list:
    """What was given to the worker and the executor for change requests: (what, deployment id)."""
    return []


@pytest.fixture
def api(provider, queued, handed_over):
    app = create_app()
    client = OidcClient(get_settings(), http=provider)
    app.dependency_overrides[get_oidc] = lambda: client
    app.dependency_overrides[get_enqueue] = lambda: queued.append
    app.dependency_overrides[get_enqueue_change] = lambda: lambda what, id_: handed_over.append((what, id_))
    return app


@pytest.fixture
def browser(api) -> Callable[[], TestClient]:
    """A new browser: its own cookies, and the header our frontend sends."""
    return lambda: TestClient(
        api, base_url=BASE, follow_redirects=False, headers={"X-Requested-With": "nsh"},
        raise_server_exceptions=False,
    )  # fmt: skip


def sign_in(client: TestClient, provider: TestClient, user: str, return_to: str = "/"):
    """Walk the whole flow: our login, the provider's form, our callback."""
    start = client.get("/api/v1/auth/login", params={"return_to": return_to})
    assert start.status_code == 303, start.text
    from urllib.parse import parse_qs, urlsplit

    q = {k: v[0] for k, v in parse_qs(urlsplit(start.headers["location"]).query).items()}
    assert provider.get(start.headers["location"]).status_code == 200
    chosen = provider.post("/authorize", data={"user": user, **{k: q[k] for k in ("state", "nonce", "code_challenge")}})
    return client.get(chosen.headers["location"])


def confirm(client: TestClient, provider: TestClient, user: str, **changes: str):
    """The fresh multi-factor check, the way the browser does it. `changes` are what an attacker would alter."""
    from urllib.parse import parse_qs, urlsplit

    start = client.get("/api/v1/auth/step-up")
    q = {k: v[0] for k, v in parse_qs(urlsplit(start.headers["location"]).query).items()}
    assert q["prompt"] == "login" and q["max_age"] == "0"
    form = {"user": user, "acrs": "c1"} | {k: q[k] for k in ("state", "nonce", "code_challenge")} | changes
    return client.get(provider.post("/authorize", data=form).headers["location"])


@pytest.fixture
def as_user(browser, provider) -> Callable[..., TestClient]:
    """Signed in and freshly confirmed, unless `fresh` is false."""

    def _go(user: str, *, fresh: bool = True) -> TestClient:
        client = browser()
        done = sign_in(client, provider, user)
        assert done.headers["location"] == "/", done.headers["location"]
        if fresh:
            assert confirm(client, provider, user).headers["location"] == "/confirmed"
        return client

    return _go


@pytest.fixture
def simulator(monkeypatch) -> dict[str, str]:
    """Connect the worker code to the simulator in this process. Returns the switch for its faults."""
    from app.modules.firewalls import infrastructure

    real = infrastructure.httpx.Client

    def client(*args, **kwargs):
        kwargs.pop("timeout", None)
        return TestClient(panos_sim.app, base_url="http://panos-sim:8080") if not args else real(*args, **kwargs)

    monkeypatch.setattr(infrastructure.httpx, "Client", client)
    monkeypatch.setattr("connectors.panos.client.time.sleep", lambda _: None)
    monkeypatch.setitem(panos_sim.STATE, "fault", "none")
    monkeypatch.setattr("app.modules.changes.deployment._POLL_SECONDS", 0)
    # The simulated load moves with the clock, and tests must not depend on the time of day.
    monkeypatch.setattr(panos_sim, "math", SimpleNamespace(sin=lambda _: 0.0))
    panos_sim.change_policy({})
    snow_sim.reset()
    return panos_sim.STATE


@pytest.fixture
def sim(simulator):
    """The two simulated systems, by type."""
    from sqlalchemy import select

    from app.modules.integrations import application as integrations
    from app.modules.integrations.infrastructure import Integration

    with get_sessionmaker()() as db:
        integrations.seed_simulated(db, get_settings().simulator_url)
        db.commit()
        return dict(db.execute(select(Integration.type, Integration.id)).all())


@pytest.fixture
def run(queued):
    """Start a job through the API, do the worker's part, and return the finished job."""
    from app.modules.jobs import application as jobs

    def _run(client, integration_id, what="sync"):
        r = client.post(f"/api/v1/integrations/{integration_id}/{what}")
        assert r.status_code == 202, r.text
        with get_sessionmaker()() as db:
            jobs.run(db, queued.pop())
        return client.get(f"/api/v1/jobs/{r.json()['id']}").json()

    return _run
