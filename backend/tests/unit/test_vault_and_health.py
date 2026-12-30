from datetime import date

import httpx
import pytest

from app.core.config import Settings
from app.core.vault import VaultError, read_secret
from app.modules.firewalls.domain import judge, support
from connectors.contracts import HealthReading


def settings(**extra) -> Settings:
    base = {"database_url": "x", "session_secret": "s" * 40, "vault_tenant_id": "t", "vault_client_id": "c"}
    return Settings(**(base | {"vault_client_secret": "vs3cret"} | extra))


def vault(status=200, body=None, token_status=200):
    def handler(request):
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(token_status, json={"access_token": "tok"})
        assert str(request.url).startswith("https://kv-hub.vault.azure.net/secrets/panorama-read")
        assert request.headers["authorization"] == "Bearer tok"
        return httpx.Response(status, json=body or {"value": " the-key\n"})

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_reads_a_secret():
    assert read_secret(settings(), "kv-hub", "panorama-read", vault()) == "the-key"


@pytest.mark.parametrize(
    ("client", "message"),
    [
        (vault(404), "does not exist"),
        (vault(403), "may not read"),
        (vault(500), "status 500"),
        (vault(token_status=401), "refused"),
        (vault(body={"value": "old", "attributes": {"exp": 1}}), "expired"),
    ],
)
def test_problems_are_named_without_secrets(client, message):
    with pytest.raises(VaultError, match=message) as e:
        read_secret(settings(), "kv-hub", "panorama-read", client)
    assert "vs3cret" not in str(e.value)


def test_no_identity_is_said_plainly():
    with pytest.raises(VaultError, match="no access"):
        read_secret(settings(vault_client_id=""), "kv-hub", "x")


@pytest.mark.parametrize(
    ("reading", "expected"),
    [
        (HealthReading(management_cpu=20, dataplane_cpu=30, disk_used=40), "good"),
        (HealthReading(dataplane_cpu=80), "warning"),
        (HealthReading(dataplane_cpu=80, disk_used=95), "critical"),
        (HealthReading(sessions=81, sessions_max=100), "warning"),
        (HealthReading(), "unknown"),
    ],
)
def test_health_levels(reading, expected):
    assert judge(reading)[0] == expected


@pytest.mark.parametrize(
    ("version", "status"),
    [
        ("12.1.2", "supported"), ("11.1.6-h3", "ending_soon"), ("10.2.12", "extended_only"),
        ("10.1.14", "ended"), ("13.0.0", "unknown"), ("Unknown", "unknown"),
    ],
)  # fmt: skip
def test_support_dates(version, status):
    assert support(version, date(2026, 12, 30)).status == status
