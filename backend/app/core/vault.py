"""Reads secrets from Azure Key Vault. Only the worker is given an identity that may do this."""

from datetime import timedelta
from typing import Any

import httpx

from app.core.config import ENTRA_HOST, Settings
from app.core.db import utcnow


class VaultError(Exception):
    """Safe to show: it names the problem, never the secret."""


def read_secret(settings: Settings, vault_name: str, secret_name: str, http: httpx.Client | None = None) -> str:
    if not settings.vault_configured:
        raise VaultError("The Hub has no access to Key Vault yet. Set the NSH_VAULT_ values on the server.")
    client = http or httpx.Client(timeout=15)
    try:
        token = _token(settings, client)
        response = client.get(
            f"https://{vault_name}.vault.azure.net/secrets/{secret_name}",
            params={"api-version": "7.4"},
            headers={"Authorization": f"Bearer {token}"},
        )
    except httpx.HTTPError as exc:
        raise VaultError("Key Vault cannot be reached.") from exc
    finally:
        if http is None:
            client.close()
    if response.status_code == 404:
        raise VaultError(f"The secret {secret_name} does not exist in {vault_name}.")
    if response.status_code in (401, 403):
        raise VaultError(f"The Hub may not read secrets in {vault_name}.")
    if response.status_code != 200:
        raise VaultError(f"Key Vault answered with status {response.status_code}.")
    body: dict[str, Any] = response.json()
    expires = (body.get("attributes") or {}).get("exp")
    if expires and expires < (utcnow() - timedelta(minutes=1)).timestamp():
        raise VaultError(f"The secret {secret_name} has expired.")
    return str(body["value"]).strip()


def _token(settings: Settings, client: httpx.Client) -> str:
    response = client.post(
        f"https://{ENTRA_HOST}/{settings.vault_tenant_id or settings.entra_tenant_id}/oauth2/v2.0/token",
        data={
            "grant_type": "client_credentials",
            "client_id": settings.vault_client_id,
            "client_secret": settings.vault_client_secret.get_secret_value(),
            "scope": "https://vault.azure.net/.default",
        },
    )
    if response.status_code != 200:
        raise VaultError("Entra ID refused the Hub's Key Vault identity.")
    return str(response.json()["access_token"])
