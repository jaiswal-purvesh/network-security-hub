"""Access control for routes. Every route names its permission; a test fails if one does not."""

from dataclasses import replace
from datetime import timedelta
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db, utcnow
from app.core.errors import PermissionDenied
from app.modules.access import visibility
from app.modules.identity import application as identity
from app.modules.identity.domain import FRESH_MFA, PERMISSIONS, Principal

Db = Annotated[Session, Depends(get_db)]
Config = Annotated[Settings, Depends(get_settings)]


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def current_user(request: Request, db: Db, settings: Config) -> Principal:
    token = request.cookies.get(settings.session_cookie_name)
    principal = identity.authenticate(db, settings, token, client_ip(request))
    own = visibility.own_scopes(db, principal.roles, principal.groups)
    visibility.apply(db, own, principal.user_id)
    return replace(principal, own_scopes=own)


SignedIn = Annotated[Principal, Depends(current_user)]


class RequirePermission:
    def __init__(self, permission: str):
        if permission not in PERMISSIONS:
            raise ValueError(f"Unknown permission {permission}")
        self.permission = permission

    def __call__(self, principal: SignedIn, request: Request, db: Db, settings: Config) -> Principal:
        if not principal.can(self.permission):
            identity.record(
                db,
                principal,
                "access.denied",
                outcome="denied",
                details={"needs": self.permission, "method": request.method, "path": request.url.path},
            )
            db.commit()
            raise PermissionDenied(f"This needs the permission: {PERMISSIONS[self.permission]}.")
        # Here and not in each route, so that a new route cannot forget it.
        if self.permission in FRESH_MFA and request.method not in ("GET", "HEAD") and not _fresh(principal, settings):
            raise PermissionDenied("Confirm who you are to continue.", code="mfa_required")
        return principal


def _fresh(principal: Principal, settings: Settings) -> bool:
    limit = timedelta(minutes=settings.fresh_mfa_minutes)
    return principal.mfa_at is not None and utcnow() - principal.mfa_at <= limit


def require(permission: str) -> RequirePermission:
    return RequirePermission(permission)
