import base64
import hashlib
import json
import secrets
import uuid
from datetime import datetime
from typing import Annotated, Literal
from urllib.parse import quote, urlencode

import structlog
from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, ConfigDict, Field

from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.core.oidc import OidcClient
from app.core.pagination import Page, PageParams, page_params
from app.modules.identity import application as identity
from app.modules.identity.dependencies import Config, Db, SignedIn, client_ip, require
from app.modules.identity.domain import PERMISSIONS, Principal, safe_return_path
from app.modules.identity.infrastructure import User

log = structlog.get_logger(__name__)
_STATE_COOKIE = "nsh_signin"
_STATE_PATH = "/api/v1/auth"
_STATE_SECONDS = 600

auth_router = APIRouter(prefix="/auth", tags=["Sign-in"])
router = APIRouter(tags=["Users and roles"])

_oidc: OidcClient | None = None


def get_oidc() -> OidcClient:
    global _oidc
    if _oidc is None:
        _oidc = OidcClient(get_settings())
    return _oidc


Oidc = Annotated[OidcClient, Depends(get_oidc)]


def _fernet(settings: Settings) -> Fernet:
    digest = hashlib.sha256(b"nsh-signin:" + settings.session_secret.get_secret_value().encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


# -- sign-in


class AuthConfig(BaseModel):
    provider: Literal["entra", "dev"]
    configured: bool
    environment: str


@auth_router.get("/config", summary="How to sign in")
def auth_config(settings: Config) -> AuthConfig:
    return AuthConfig(
        provider=settings.oidc_provider, configured=settings.oidc_configured, environment=settings.environment
    )


def _login_error(code: str) -> RedirectResponse:
    response = RedirectResponse(f"/login?error={quote(code)}", status_code=303)
    response.delete_cookie(_STATE_COOKIE, path=_STATE_PATH)
    return response


@auth_router.get("/login", summary="Start sign-in", response_class=RedirectResponse, status_code=303)
def login(settings: Config, oidc: Oidc, return_to: str | None = None) -> RedirectResponse:
    try:
        attempt = oidc.begin()
    except AppError as exc:
        return _login_error(exc.code)
    # State, nonce and verifier live in an encrypted cookie, which ties the answer to this browser.
    sealed = _fernet(settings).encrypt(
        json.dumps([attempt.state, attempt.nonce, attempt.verifier, safe_return_path(return_to)]).encode()
    )
    response = RedirectResponse(attempt.url, status_code=303)
    response.set_cookie(
        _STATE_COOKIE, sealed.decode(), max_age=_STATE_SECONDS, path=_STATE_PATH,
        httponly=True, secure=settings.cookie_secure, samesite="lax",
    )  # fmt: skip
    return response


@auth_router.get("/callback", summary="Finish sign-in", response_class=RedirectResponse, status_code=303)
def callback(
    request: Request,
    db: Db,
    settings: Config,
    oidc: Oidc,
    code: Annotated[str | None, Query(max_length=4096)] = None,
    state: Annotated[str | None, Query(max_length=200)] = None,
    error: Annotated[str | None, Query(max_length=200)] = None,
) -> RedirectResponse:
    try:
        sealed = request.cookies.get(_STATE_COOKIE, "")
        expected, nonce, verifier, return_to = json.loads(
            _fernet(settings).decrypt(sealed.encode(), ttl=_STATE_SECONDS)
        )
    except (InvalidToken, ValueError):
        return _login_error("sign_in_expired")
    if not state or not secrets.compare_digest(state.encode(), expected.encode()):
        return _login_error("sign_in_expired")
    if error or not code:
        log.warning("oidc_provider_returned_error", error=error)
        return _login_error("sign_in_rejected")
    try:
        who = oidc.finish(code, nonce, verifier)
        token = identity.sign_in(db, settings, who, ip=client_ip(request), user_agent=request.headers.get("user-agent"))
    except AppError as exc:
        return _login_error(exc.code)
    response = RedirectResponse(return_to, status_code=303)
    response.delete_cookie(_STATE_COOKIE, path=_STATE_PATH)
    response.set_cookie(
        settings.session_cookie_name, token, max_age=settings.session_absolute_hours * 3600, path="/",
        httponly=True, secure=settings.cookie_secure, samesite="lax",
    )  # fmt: skip
    return response


class SignedOut(BaseModel):
    redirect_to: str


@auth_router.post("/logout", summary="Sign out")
def logout(response: Response, principal: SignedIn, db: Db, settings: Config, oidc: Oidc) -> SignedOut:
    identity.sign_out(db, principal)
    response.delete_cookie(
        settings.session_cookie_name, path="/", secure=settings.cookie_secure, httponly=True, samesite="lax"
    )
    return SignedOut(redirect_to=oidc.logout_url() or "/login?" + urlencode({"signed_out": 1}))


# -- the signed-in user


class RoleRef(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    code: str
    name: str


class Me(BaseModel):
    id: uuid.UUID
    email: str
    display_name: str
    roles: list[RoleRef]
    permissions: list[str]
    environment: str
    idle_minutes: int


@router.get("/me", summary="The signed-in user")
def me(principal: SignedIn, db: Db, settings: Config) -> Me:
    names = {r.code: r.name for r, _ in identity.list_roles(db)}
    return Me(
        id=principal.user_id,
        email=principal.email,
        display_name=principal.display_name,
        roles=[RoleRef(code=c, name=names.get(c, c)) for c in principal.roles],
        permissions=sorted(principal.permissions),
        environment=settings.environment,
        idle_minutes=settings.session_idle_minutes,
    )


# -- administration


class Assignment(BaseModel):
    role: str
    role_name: str
    source: Literal["entra", "manual"]


class UserOut(BaseModel):
    id: uuid.UUID
    email: str
    display_name: str
    is_active: bool
    last_login_at: datetime | None
    created_at: datetime
    roles: list[Assignment]

    @classmethod
    def of(cls, user: User) -> "UserOut":
        return cls(
            id=user.id,
            email=user.email,
            display_name=user.display_name,
            is_active=user.is_active,
            last_login_at=user.last_login_at,
            created_at=user.created_at,
            roles=[
                Assignment(role=a.role.code, role_name=a.role.name, source=a.source)  # type: ignore[arg-type]
                for a in sorted(user.assignments, key=lambda a: (a.role.name, a.source))
            ],
        )


class UserDetail(UserOut):
    active_sessions: int


class ActiveIn(BaseModel):
    is_active: bool


class RolesIn(BaseModel):
    roles: list[Annotated[str, Field(max_length=50)]] = Field(max_length=20)


class Revoked(BaseModel):
    sessions_ended: int


@router.get("/users", summary="List users")
def list_users(
    db: Db,
    _: Annotated[Principal, Depends(require("user:view"))],
    params: Annotated[PageParams, Depends(page_params)],
    q: Annotated[str | None, Query(max_length=100)] = None,
    active: bool | None = None,
    role: Annotated[str | None, Query(max_length=50)] = None,
) -> Page[UserOut]:
    rows, cursor = identity.list_users(db, params, q=q, active=active, role=role)
    return Page(items=[UserOut.of(u) for u in rows], next_cursor=cursor)


@router.get("/users/{user_id}", summary="One user")
def get_user(
    user_id: uuid.UUID, db: Db, settings: Config, _: Annotated[Principal, Depends(require("user:view"))]
) -> UserDetail:
    user = identity.get_user(db, user_id)
    return UserDetail(
        **UserOut.of(user).model_dump(), active_sessions=identity.active_session_count(db, settings, user.id)
    )


@router.patch("/users/{user_id}", summary="Enable or disable a user")
def set_active(
    user_id: uuid.UUID,
    body: ActiveIn,
    db: Db,
    principal: Annotated[Principal, Depends(require("user:manage"))],
) -> UserOut:
    return UserOut.of(identity.set_active(db, principal, user_id, body.is_active))


@router.put("/users/{user_id}/roles", summary="Set the roles assigned in the Hub")
def set_roles(
    user_id: uuid.UUID,
    body: RolesIn,
    db: Db,
    principal: Annotated[Principal, Depends(require("user:manage"))],
) -> UserOut:
    return UserOut.of(identity.set_manual_roles(db, principal, user_id, body.roles))


@router.post("/users/{user_id}/revoke-sessions", summary="Sign a user out everywhere")
def revoke_sessions(
    user_id: uuid.UUID, db: Db, principal: Annotated[Principal, Depends(require("user:manage"))]
) -> Revoked:
    return Revoked(sessions_ended=identity.revoke_sessions(db, principal, user_id))


class RoleOut(BaseModel):
    code: str
    name: str
    description: str
    permissions: list[str]
    user_count: int


class PermissionOut(BaseModel):
    code: str
    description: str


class RoleMatrix(BaseModel):
    roles: list[RoleOut]
    permissions: list[PermissionOut]


@router.get("/roles", summary="Roles and what each one allows")
def roles(db: Db, _: Annotated[Principal, Depends(require("user:view"))]) -> RoleMatrix:
    return RoleMatrix(
        roles=[
            RoleOut(
                code=r.code,
                name=r.name,
                description=r.description,
                permissions=sorted(p.code for p in r.permissions),
                user_count=n,
            )
            for r, n in identity.list_roles(db)
        ],
        permissions=[PermissionOut(code=c, description=d) for c, d in PERMISSIONS.items()],
    )
