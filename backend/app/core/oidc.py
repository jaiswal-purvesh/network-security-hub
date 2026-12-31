"""OpenID Connect client: authorization code flow with PKCE, all on the server."""

import base64
import hashlib
import json
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx
import structlog
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet

from app.core.config import Settings
from app.core.errors import AppError, ServiceUnavailable

log = structlog.get_logger(__name__)


class SignInRejected(AppError):
    status, code = 401, "sign_in_rejected"


@dataclass(frozen=True)
class Identity:
    tenant_id: str
    subject: str
    email: str
    display_name: str
    groups: list[str]
    # Proof of a fresh multi-factor check: which authentication contexts were met, and when.
    auth_contexts: tuple[str, ...] = ()
    authenticated_at: int | None = None


@dataclass(frozen=True)
class LoginRequest:
    url: str
    state: str
    nonce: str
    verifier: str


class OidcClient:
    _CACHE_SECONDS = 3600

    def __init__(self, settings: Settings, http: httpx.Client | None = None):
        self._s = settings
        self._http = http or httpx.Client(timeout=10, follow_redirects=False)
        self._lock = threading.Lock()
        self._metadata: tuple[float, dict[str, Any]] | None = None
        self._keys: tuple[float, KeySet] | None = None

    def begin(self, *, step_up_for: str | None = None) -> LoginRequest:
        """With `step_up_for`, that person has to prove who they are again, with the second factor."""
        meta = self._discover()
        state, nonce, verifier = (secrets.token_urlsafe(n) for n in (32, 32, 64))
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        extra = {}
        if step_up_for:
            wanted = {"id_token": {"acrs": {"essential": True, "value": self._s.mfa_auth_context}}}
            extra = {"claims": json.dumps(wanted), "prompt": "login", "max_age": "0", "login_hint": step_up_for}
        query = urlencode(
            {
                "client_id": self._s.oidc_client_id,
                "response_type": "code",
                "redirect_uri": self._s.oidc_redirect_uri,
                "response_mode": "query",
                "scope": "openid profile email",
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
            | extra
        )
        return LoginRequest(f"{meta['authorization_endpoint']}?{query}", state, nonce, verifier)

    def finish(self, code: str, nonce: str, verifier: str) -> Identity:
        meta = self._discover()
        try:
            response = self._http.post(
                meta["token_endpoint"],
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": self._s.oidc_redirect_uri,
                    "client_id": self._s.oidc_client_id,
                    "client_secret": self._s.oidc_client_secret.get_secret_value(),
                    "code_verifier": verifier,
                },
            )
        except httpx.HTTPError as exc:
            raise ServiceUnavailable("The identity provider cannot be reached.") from exc
        if response.status_code != 200:
            # Entra's error code (AADSTS...) helps support. The body itself is not logged.
            log.warning("oidc_code_exchange_failed", status=response.status_code, error=_error_code(response))
            raise SignInRejected("The identity provider did not accept the sign-in.")
        id_token = response.json().get("id_token")
        if not id_token:
            raise SignInRejected("The identity provider returned no identity.")
        return self._identity(self._validate(id_token, nonce))

    def logout_url(self) -> str | None:
        try:
            endpoint = self._discover().get("end_session_endpoint")
        except AppError:
            return None  # signing out here must work even when the provider is down
        if not endpoint:
            return None
        return f"{endpoint}?" + urlencode(
            {
                "post_logout_redirect_uri": f"{self._s.public_base_url}/login?signed_out=1",
                "client_id": self._s.oidc_client_id,
            }
        )

    # -- internals

    def _get_json(self, url: str) -> dict[str, Any]:
        try:
            response = self._http.get(url)
            response.raise_for_status()
            return response.json()
        except (httpx.HTTPError, ValueError) as exc:
            log.error("oidc_provider_unreachable", url=url, error=type(exc).__name__)
            raise ServiceUnavailable("The identity provider cannot be reached.") from exc

    def _discover(self) -> dict[str, Any]:
        if not self._s.oidc_configured:
            raise ServiceUnavailable("Sign-in is not configured yet.", code="oidc_not_configured")
        with self._lock:
            if self._metadata and time.monotonic() - self._metadata[0] < self._CACHE_SECONDS:
                return self._metadata[1]
            meta = self._get_json(self._s.oidc_discovery_url)
            if meta.get("issuer") != self._s.oidc_issuer:
                log.error("oidc_issuer_mismatch", expected=self._s.oidc_issuer, received=meta.get("issuer"))
                raise ServiceUnavailable("The identity provider is not the expected one.")
            self._metadata = (time.monotonic(), meta)
            return meta

    def _key_set(self, *, refresh: bool = False) -> KeySet:
        jwks_uri = self._discover()["jwks_uri"]
        with self._lock:
            if not refresh and self._keys and time.monotonic() - self._keys[0] < self._CACHE_SECONDS:
                return self._keys[1]
            keys = KeySet.import_key_set(self._get_json(jwks_uri))  # type: ignore[arg-type]
            self._keys = (time.monotonic(), keys)
            return keys

    def _validate(self, id_token: str, nonce: str) -> dict[str, Any]:
        try:
            try:
                token = jwt.decode(id_token, self._key_set(), algorithms=["RS256"])
            except (JoseError, ValueError):
                # The provider may have rotated its keys since we cached them.
                token = jwt.decode(id_token, self._key_set(refresh=True), algorithms=["RS256"])
            registry = jwt.JWTClaimsRegistry(
                leeway=60,
                iss={"essential": True, "value": self._s.oidc_issuer},
                aud={"essential": True, "value": self._s.oidc_client_id},
                exp={"essential": True},
                nonce={"essential": True, "value": nonce},
            )
            registry.validate(token.claims)
        except (JoseError, ValueError) as exc:
            log.warning("oidc_token_invalid", error=type(exc).__name__)
            raise SignInRejected("The identity could not be verified.") from exc
        claims = token.claims
        if self._s.oidc_provider == "entra" and claims.get("tid") != self._s.entra_tenant_id:
            raise SignInRejected("This account belongs to another organisation.")
        return claims

    def _identity(self, claims: dict[str, Any]) -> Identity:
        # Entra leaves out the list when someone is in too many groups and sends a pointer instead.
        if "groups" in (claims.get("_claim_names") or {}) or claims.get("hasgroups"):
            raise SignInRejected(
                "Your account is in too many groups to read. Ask the Entra administrator to send only "
                "groups assigned to this application.",
                code="groups_overage",
            )
        subject = claims.get("oid") or claims.get("sub")
        email = claims.get("email") or claims.get("preferred_username")
        if not subject or not email:
            raise SignInRejected("The identity has no object id or email address.")
        return Identity(
            tenant_id=str(claims.get("tid") or self._s.oidc_issuer)[:100],
            subject=str(subject),
            email=str(email).strip().lower(),
            display_name=str(claims.get("name") or email),
            groups=[str(g) for g in claims.get("groups") or []],
            auth_contexts=_contexts(claims.get("acrs")),
            authenticated_at=claims["auth_time"] if isinstance(claims.get("auth_time"), int) else None,
        )


def _contexts(value: Any) -> tuple[str, ...]:
    return tuple(str(v) for v in value) if isinstance(value, list) else (value,) if isinstance(value, str) else ()


def _error_code(response: httpx.Response) -> str | None:
    try:
        body = response.json()
        return str(body.get("error_codes") or body.get("error"))[:100]
    except ValueError:
        return None
