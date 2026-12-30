import os

import pytest

from app.core.config import Settings

GOOD = {
    "environment": "production",
    "public_base_url": "https://hub.example.com",
    "database_url": "postgresql+psycopg://x",
    "session_secret": "k" * 48,
    "oidc_provider": "entra",
    "entra_tenant_id": "11111111-1111-1111-1111-111111111111",
    "oidc_client_id": "client",
    "oidc_client_secret": "s3",
    "oidc_role_map": {"g": "platform_admin"},
}


@pytest.fixture(autouse=True)
def no_environment(monkeypatch):
    for name in [n for n in os.environ if n.startswith("NSH_")]:
        monkeypatch.delenv(name)


def test_good_production_settings_start():
    s = Settings(**GOOD)
    assert s.session_cookie_name.startswith("__Host-")
    assert s.oidc_issuer == "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0"


@pytest.mark.parametrize(
    "change",
    [
        {"public_base_url": "http://hub.example.com"},
        {"oidc_provider": "dev"},
        {"entra_tenant_id": ""},
        {"oidc_client_secret": ""},
        {"oidc_role_map": {}},
        {"session_secret": "short"},
        {"session_secret": "development-only-secret-development-only"},
        {"log_level": "DEBUG"},
    ],
)
def test_unsafe_production_settings_do_not_start(change):
    with pytest.raises(ValueError):
        Settings(**(GOOD | change))


def test_start_up_error_does_not_print_values():
    with pytest.raises(ValueError) as e:
        Settings(**(GOOD | {"oidc_client_secret": "hunter2-value", "oidc_provider": "dev"}))
    assert "hunter2" not in str(e.value) and "must be entra" in str(e.value)
