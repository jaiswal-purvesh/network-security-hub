"""Access control for routes. Every route names its permission; a test fails if one does not."""

from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.errors import PermissionDenied
from app.modules.identity import application as identity
from app.modules.identity.domain import PERMISSIONS, Principal

Db = Annotated[Session, Depends(get_db)]
Config = Annotated[Settings, Depends(get_settings)]


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def current_user(request: Request, db: Db, settings: Config) -> Principal:
    token = request.cookies.get(settings.session_cookie_name)
    return identity.authenticate(db, settings, token, client_ip(request))


SignedIn = Annotated[Principal, Depends(current_user)]


class RequirePermission:
    def __init__(self, permission: str):
        if permission not in PERMISSIONS:
            raise ValueError(f"Unknown permission {permission}")
        self.permission = permission

    def __call__(self, principal: SignedIn, request: Request, db: Db) -> Principal:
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
        return principal


def require(permission: str) -> RequirePermission:
    return RequirePermission(permission)
