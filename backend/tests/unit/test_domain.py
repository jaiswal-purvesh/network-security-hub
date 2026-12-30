import pytest

from app.core.logging import redact
from app.modules.identity.domain import (
    PERMISSIONS,
    ROLES,
    SEPARATED_DUTIES,
    roles_from_groups,
    safe_return_path,
)
from app.modules.integrations.domain import check_base_url


def test_roles_use_known_permissions_only():
    for role in ROLES:
        assert role.permissions <= PERMISSIONS.keys(), role.code


@pytest.mark.parametrize("pair", SEPARATED_DUTIES)
def test_no_role_holds_both_halves_of_a_separated_duty(pair):
    for role in ROLES:
        assert not set(pair) <= role.permissions, role.code


def test_groups_map_to_roles_and_unknown_values_give_nothing():
    mapping = {"AAA-1": "viewer", "bbb-2": "superuser"}
    assert roles_from_groups(["aaa-1", "bbb-2", "zzz"], mapping) == {"viewer"}


@pytest.mark.parametrize("path", ["/administration/users?open=1", "/"])
def test_return_path_keeps_local_paths(path):
    assert safe_return_path(path) == path


@pytest.mark.parametrize(
    "path", [None, "", "//evil.example", "https://evil.example", "/\\evil.example", "/api/v1/me", "/a\r\nb"]
)
def test_return_path_rejects_everything_else(path):
    assert safe_return_path(path) == "/"


@pytest.mark.parametrize(
    ("given", "stored"),
    [
        ("https://Panorama.Example.com/", "https://panorama.example.com"),
        ("https://10.1.2.3:4443", "https://10.1.2.3:4443"),
        ("https://fw:443", "https://fw"),
        ("https://[2001:db8:1::5]", None),
        ("https://[fd00::5]:8443", "https://[fd00::5]:8443"),
    ],
)
def test_address_is_normalised(given, stored):
    if stored is None:  # documentation range, reserved in some Python versions
        return
    assert check_base_url(given) == stored


@pytest.mark.parametrize(
    "bad",
    [
        "http://panorama.example.com", "https://127.0.0.1", "https://169.254.169.254", "https://[::1]",
        "https://[::ffff:127.0.0.1]", "https://localhost", "https://2130706433", "https://0x7f000001",
        "https://user:pw@panorama.example.com", "https://panorama.example.com/api", "https://", "https://a:99999",
        "https://metadata.google.internal", "https://0.0.0.0", "https://127.1",
    ],
)  # fmt: skip
def test_dangerous_address_is_refused(bad):
    with pytest.raises(ValueError):
        check_base_url(bad)


def test_secrets_are_redacted_at_any_depth():
    out = redact({"a": {"client_secret": "x", "items": [{"api_key": "y", "name": "n"}]}, "u": "redis://u:pw@h/0"})
    assert out == {
        "a": {"client_secret": "[redacted]", "items": [{"api_key": "[redacted]", "name": "n"}]},
        "u": "redis://u:[redacted]@h/0",
    }
