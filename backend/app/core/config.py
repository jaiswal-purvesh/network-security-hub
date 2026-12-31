"""Typed settings. Every value comes from the environment or from a file in /run/secrets."""

from functools import lru_cache
from pathlib import Path
from typing import Literal, Self
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_SECRETS_DIR = Path("/run/secrets")
ENTRA_HOST = "login.microsoftonline.com"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="NSH_",
        secrets_dir=str(_SECRETS_DIR) if _SECRETS_DIR.is_dir() else None,
        extra="ignore",
        hide_input_in_errors=True,  # a start-up error must not print secrets into the log
    )

    environment: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_format: Literal["json", "console"] = "json"

    # The address people type in the browser. Used for redirects, cookies and the origin check.
    public_base_url: str = "http://localhost:18080"

    database_url: SecretStr
    # Owner account, used only by migrations and seeding.
    migration_database_url: SecretStr | None = None
    db_pool_size: int = Field(default=10, ge=1, le=100)

    redis_url: SecretStr = SecretStr("redis://localhost:6379/0")

    # Encrypts the short-lived sign-in cookie.
    session_secret: SecretStr
    session_idle_minutes: int = Field(default=30, ge=5, le=480)
    session_absolute_hours: int = Field(default=10, ge=1, le=24)

    # "entra" is the real thing. "dev" is the local identity provider in simulators/oidc.
    oidc_provider: Literal["entra", "dev"] = "entra"
    entra_tenant_id: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: SecretStr = SecretStr("")
    oidc_dev_issuer: str = "http://localhost:19000"
    oidc_dev_discovery_url: str = "http://localhost:19000/.well-known/openid-configuration"
    # Entra group object id -> role code, for example {"0f3c...": "platform_admin"}
    oidc_role_map: dict[str, str] = Field(default_factory=dict)

    # Conditional Access authentication context that a sensitive action needs, and how long a check stays fresh.
    mfa_auth_context: str = Field(default="c1", pattern=r"^c([1-9]|[1-9]\d)$")
    fresh_mfa_minutes: int = Field(default=15, ge=1, le=60)

    # Sign-in without Entra ID, for the day it is down. Accounts are created on the server only.
    emergency_sign_in: bool = False
    emergency_key: SecretStr = SecretStr("")  # encrypts the authenticator secrets
    emergency_session_minutes: int = Field(default=60, ge=15, le=240)

    # Identity that may read connector credentials. Give it to the worker only, never to the API.
    vault_tenant_id: str = ""
    vault_client_id: str = ""
    vault_client_secret: SecretStr = SecretStr("")

    # The process that carries out approved changes. It has its own Key Vault identity, because it alone may read
    # the credentials that can change a firewall. False everywhere else.
    executor: bool = False
    # Off until writing was tried on a Panorama that does not matter. The simulator is always allowed.
    changes_live_writes: bool = False

    # Address of the firewall simulator. Only integrations at this address may deliver simulated data.
    simulator_url: str = ""

    @property
    def vault_configured(self) -> bool:
        return bool(self.vault_client_id and self.vault_client_secret.get_secret_value())

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def cookie_secure(self) -> bool:
        return self.public_base_url.startswith("https://")

    @property
    def session_cookie_name(self) -> str:
        # The __Host- prefix makes the browser refuse the cookie unless it is Secure and host-only.
        return "__Host-nsh_session" if self.cookie_secure else "nsh_session"

    @property
    def oidc_issuer(self) -> str:
        if self.oidc_provider == "entra":
            return f"https://{ENTRA_HOST}/{self.entra_tenant_id}/v2.0"
        return self.oidc_dev_issuer

    @property
    def oidc_discovery_url(self) -> str:
        if self.oidc_provider == "entra":
            return f"{self.oidc_issuer}/.well-known/openid-configuration"
        return self.oidc_dev_discovery_url

    @property
    def oidc_redirect_uri(self) -> str:
        return f"{self.public_base_url}/api/v1/auth/callback"

    @property
    def oidc_configured(self) -> bool:
        tenant_ok = bool(self.entra_tenant_id) or self.oidc_provider == "dev"
        return tenant_ok and bool(self.oidc_client_id) and bool(self.oidc_client_secret.get_secret_value())

    @model_validator(mode="after")
    def _validate(self) -> Self:
        self.public_base_url = self.public_base_url.rstrip("/")
        parts = urlsplit(self.public_base_url)
        if parts.scheme not in ("http", "https") or not parts.netloc or parts.path:
            raise ValueError("NSH_PUBLIC_BASE_URL must be scheme and host only, such as https://hub.example.com")
        if len(self.session_secret.get_secret_value()) < 32:
            raise ValueError("NSH_SESSION_SECRET must be at least 32 characters")
        if self.emergency_sign_in and len(self.emergency_key.get_secret_value()) < 32:
            raise ValueError("NSH_EMERGENCY_KEY must be at least 32 characters when emergency sign-in is on")
        if self.is_production:
            self._validate_production()
        return self

    def _validate_production(self) -> None:
        """Refuse to start with settings that are only acceptable on a laptop."""
        problems = []
        if not self.cookie_secure:
            problems.append("NSH_PUBLIC_BASE_URL must use https")
        if self.oidc_provider != "entra":
            problems.append("NSH_OIDC_PROVIDER must be entra")
        if not self.oidc_configured:
            problems.append("Entra tenant id, client id and client secret are required")
        if not self.oidc_role_map:
            problems.append("NSH_OIDC_ROLE_MAP is empty, so nobody could sign in")
        if "development" in self.session_secret.get_secret_value().lower():
            problems.append("NSH_SESSION_SECRET is the development value")
        if "development" in self.emergency_key.get_secret_value().lower():
            problems.append("NSH_EMERGENCY_KEY is the development value")
        if self.simulator_url:
            problems.append("NSH_SIMULATOR_URL must be empty: simulated data has no place in production")
        if self.log_level == "DEBUG":
            problems.append("NSH_LOG_LEVEL must not be DEBUG")
        if problems:
            raise ValueError("Unsafe production settings: " + "; ".join(problems))


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
