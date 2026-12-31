"""Use cases for sign-in, sessions, users and roles. Each one commits its own transaction."""

import hashlib
import secrets
import uuid
from collections.abc import Iterable
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, exists, func, or_, select, text, update
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.db import utcnow
from app.core.errors import Conflict, NotAuthenticated, NotFound, PermissionDenied, Unprocessable
from app.core.oidc import Identity
from app.core.pagination import PageParams, paginate
from app.modules.audit import application as audit
from app.modules.identity.domain import EMERGENCY_TENANT, PERMISSIONS, ROLE_CODES, ROLES, Principal, roles_from_groups
from app.modules.identity.infrastructure import (
    Permission,
    Role,
    RolePermission,
    User,
    UserRole,
    UserSession,
)
from app.modules.notifications import application as notifications

_TOUCH_SECONDS = 60
_ADMIN_LOCK = 7_301_002


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# -- sign-in and sessions


def sign_in(db: Session, settings: Settings, identity: Identity, *, ip: str | None, user_agent: str | None) -> str:
    """Create or refresh the user, sync roles from Entra groups and open a session."""
    user = db.scalar(
        select(User).where(User.tenant_id == identity.tenant_id, User.subject == identity.subject).with_for_update()
    )
    codes = roles_from_groups(identity.groups, settings.oidc_role_map)

    def refuse(reason: str, message: str) -> None:
        # Commit first: a refused sign-in must stay on record, and lost group roles must stay lost.
        if user:
            _sync_entra_roles(db, user, codes)
        audit.record(
            db,
            action="auth.sign_in",
            outcome="denied",
            actor_id=user.id if user else None,
            actor_label=identity.email,
            details={"reason": reason},
            ip_address=ip,
        )
        db.commit()
        raise PermissionDenied(message, code=reason)

    if user and not user.is_active:
        refuse("account_disabled", "This account is disabled.")
    if not codes and not (user and any(a.source == "manual" for a in user.assignments)):
        refuse("no_role", "Your account has no role in this application.")

    is_new = user is None
    if user is None:
        user = User(tenant_id=identity.tenant_id, subject=identity.subject, email="", display_name="")
        db.add(user)
    user.email, user.display_name, user.last_login_at = identity.email, identity.display_name, utcnow()
    user.groups = sorted({g.lower() for g in identity.groups})
    db.flush()
    _sync_entra_roles(db, user, codes)

    token = open_session(db, user, timedelta(hours=settings.session_absolute_hours), ip=ip, user_agent=user_agent)
    audit.record(
        db,
        action="auth.sign_in",
        actor_id=user.id,
        actor_label=user.email,
        details={"first_time": is_new, "roles": sorted({a.role.code for a in user.assignments})},
        ip_address=ip,
    )
    if is_new:
        notifications.notify(
            db,
            [user.id],
            title="Welcome to the Network Security Hub",
            body="Your roles come from your Entra groups. You can see them in your profile menu.",
            link="/profile",
        )
    db.commit()
    return token


def open_session(
    db: Session, user: User, lifetime: timedelta, *, ip: str | None, user_agent: str | None, method: str = "entra",
) -> str:  # fmt: skip
    token, now = secrets.token_urlsafe(32), utcnow()
    db.add(
        UserSession(
            token_hash=_hash(token), user_id=user.id, last_seen_at=now, expires_at=now + lifetime, method=method,
            # Emergency sign-in always includes the second factor.
            mfa_at=now if method == "emergency" else None,
            ip_address=ip, user_agent=(user_agent or "")[:300] or None,
        )
    )  # fmt: skip
    return token


def confirm_with_entra(db: Session, settings: Settings, principal: Principal, who: Identity) -> None:
    """The person came back from Entra. Checks that it is the same one, and that the check is new and complete."""
    user = get_user(db, principal.user_id)
    age = utcnow().timestamp() - (who.authenticated_at or 0)
    reason = None
    if (who.tenant_id, who.subject) != (user.tenant_id, user.subject):
        reason = "mfa_other_account"
    elif settings.mfa_auth_context not in who.auth_contexts or not -60 <= age <= 300:
        # Entra leaves these claims out until they are configured. Without them there is no proof.
        reason = "mfa_not_proven"
    if reason:
        record(db, principal, "auth.mfa_confirm", outcome="denied", details={"reason": reason})
        db.commit()
        raise PermissionDenied("The identity check did not succeed.", code=reason)
    mark_confirmed(db, principal)


def mark_confirmed(db: Session, principal: Principal) -> None:
    db.execute(update(UserSession).where(UserSession.id == principal.session_id).values(mfa_at=utcnow()))
    record(db, principal, "auth.mfa_confirm")
    db.commit()


def _sync_entra_roles(db: Session, user: User, codes: set[str]) -> None:
    current = {a.role.code: a for a in user.assignments if a.source == "entra"}
    for code in current.keys() - codes:
        user.assignments.remove(current[code])
    if missing := codes - current.keys():
        for role in db.scalars(select(Role).where(Role.code.in_(missing))):
            user.assignments.append(UserRole(role=role, source="entra"))
    db.flush()


def authenticate(db: Session, settings: Settings, token: str | None, ip: str | None) -> Principal:
    if not token:
        raise NotAuthenticated("Sign in to continue.")
    now = utcnow()
    row = db.execute(
        select(UserSession, User)
        .join(User, User.id == UserSession.user_id)
        .where(UserSession.token_hash == _hash(token))
    ).first()
    idle_limit = now - timedelta(minutes=settings.session_idle_minutes)
    if (
        row is None
        or row.UserSession.revoked_at is not None
        or row.UserSession.expires_at <= now
        or row.UserSession.last_seen_at <= idle_limit
        or not row.User.is_active
        # Switching emergency sign-in off on the server ends its sessions at once.
        or (row.UserSession.method == "emergency" and not settings.emergency_sign_in)
    ):
        raise NotAuthenticated("Your session has ended. Sign in again.", code="session_ended")
    session, user = row
    if (now - session.last_seen_at).total_seconds() > _TOUCH_SECONDS:
        # Conditional, so a slow request cannot revive a session that was just revoked.
        db.execute(
            update(UserSession)
            .where(UserSession.id == session.id, UserSession.revoked_at.is_(None))
            .values(last_seen_at=now)
        )
        db.commit()
    return Principal(
        user_id=user.id,
        session_id=session.id,
        email=user.email,
        display_name=user.display_name,
        roles=tuple(sorted({a.role.code for a in user.assignments})),
        permissions=frozenset(p.code for a in user.assignments for p in a.role.permissions),
        ip_address=ip,
        method=session.method,
        session_ends_at=session.expires_at,
        mfa_at=session.mfa_at,
        groups=frozenset(user.groups),
    )


def sign_out(db: Session, principal: Principal) -> None:
    _revoke(db, UserSession.id == principal.session_id)
    record(db, principal, "auth.sign_out")
    db.commit()


def _revoke(db: Session, *where: Any) -> int:
    result = db.execute(update(UserSession).where(UserSession.revoked_at.is_(None), *where).values(revoked_at=utcnow()))
    return result.rowcount  # type: ignore[attr-defined]


def purge_old_sessions(db: Session) -> int:
    cutoff = utcnow() - timedelta(days=30)
    return db.execute(delete(UserSession).where(UserSession.expires_at < cutoff)).rowcount  # type: ignore[attr-defined]


def record(db: Session, principal: Principal, action: str, **kwargs: Any) -> int:
    """Audit shorthand for an action by the signed-in user. Returns the number of the entry."""
    entry = audit.record(
        db,
        action=action,
        actor_id=principal.user_id,
        actor_label=principal.email,
        ip_address=principal.ip_address,
        **kwargs,
    )
    return entry.seq


# -- users and roles


def list_users(db: Session, params: PageParams, *, q: str | None, active: bool | None, role: str | None) -> Any:
    stmt = select(User)
    if q:
        stmt = stmt.where(
            or_(User.email.icontains(q, autoescape=True), User.display_name.icontains(q, autoescape=True))
        )
    if active is not None:
        stmt = stmt.where(User.is_active == active)
    if role:
        stmt = stmt.where(exists().where(UserRole.user_id == User.id, UserRole.role_id == Role.id, Role.code == role))
    return paginate(db, stmt, params, User.created_at, User.id)


def get_user(db: Session, user_id: uuid.UUID, *, lock: bool = False) -> User:
    stmt = select(User).where(User.id == user_id)
    user = db.scalar(stmt.with_for_update(of=User) if lock else stmt)
    if user is None:
        raise NotFound("This user does not exist.")
    return user


def active_session_count(db: Session, settings: Settings, user_id: uuid.UUID | None = None) -> int:
    now = utcnow()
    stmt = select(func.count()).where(
        UserSession.revoked_at.is_(None),
        UserSession.expires_at > now,
        UserSession.last_seen_at > now - timedelta(minutes=settings.session_idle_minutes),
    )
    if user_id:
        stmt = stmt.where(UserSession.user_id == user_id)
    return db.scalar(stmt) or 0


def _not_self(principal: Principal, user_id: uuid.UUID) -> None:
    if principal.user_id == user_id:
        raise PermissionDenied("You cannot change your own access. Ask another administrator.", code="own_account")


def needs_scope(principal: Principal, scope_id: uuid.UUID) -> None:
    """Seeing a rule of a group above is needed to understand a firewall. Working on it belongs to that group."""
    if not principal.works_in(scope_id):
        raise PermissionDenied("This rule belongs to a device group that is not yours.", code="outside_scope")


def needs_all_firewalls(principal: Principal) -> None:
    if principal.limited:
        raise PermissionDenied("This needs access to all firewalls.", code="outside_scope")


def _not_emergency(user: User) -> None:
    if user.tenant_id == EMERGENCY_TENANT:
        raise PermissionDenied("Emergency accounts are managed on the server only.", code="emergency_account")


def _guard_last_admin(db: Session, user: User) -> None:
    """Called after the change, before commit. The lock stops two admins removing each other."""
    db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _ADMIN_LOCK})
    if not admin_ids(db, include_emergency=False):
        raise Conflict(f"{user.email} is the last active platform administrator.", code="last_admin")


def admin_ids(db: Session, *, include_emergency: bool = True) -> list[uuid.UUID]:
    found = ids_with_role(db, "platform_admin")
    if include_emergency:
        return found
    return list(db.scalars(select(User.id).where(User.id.in_(found), User.tenant_id != EMERGENCY_TENANT)))


def users_with_permission(db: Session, permission: str) -> list[User]:
    return list(
        db.scalars(
            select(User)
            .join(UserRole, UserRole.user_id == User.id)
            .join(RolePermission, RolePermission.role_id == UserRole.role_id)
            .join(Permission, Permission.id == RolePermission.permission_id)
            .where(Permission.code == permission, User.is_active)
            .order_by(User.display_name)
        ).unique()
    )


def ids_with_role(db: Session, role: str) -> list[uuid.UUID]:
    return list(
        db.scalars(
            select(User.id)
            .join(UserRole, UserRole.user_id == User.id)
            .join(Role, Role.id == UserRole.role_id)
            .where(Role.code == role, User.is_active)
            .distinct()
        )
    )


def set_active(db: Session, principal: Principal, user_id: uuid.UUID, active: bool) -> User:
    _not_self(principal, user_id)
    user = get_user(db, user_id, lock=True)
    _not_emergency(user)
    if user.is_active != active:
        user.is_active = active
        db.flush()
        revoked = 0
        if not active:
            _guard_last_admin(db, user)
            revoked = _revoke(db, UserSession.user_id == user.id)
        record(
            db,
            principal,
            "user.enable" if active else "user.disable",
            resource_type="user",
            resource_id=user.id,
            details={"email": user.email, "sessions_ended": revoked},
        )
        db.commit()
    return user


def revoke_sessions(db: Session, principal: Principal, user_id: uuid.UUID) -> int:
    user = get_user(db, user_id)
    count = _revoke(db, UserSession.user_id == user.id, UserSession.id != principal.session_id)
    record(
        db, principal, "user.sessions_revoke", resource_type="user", resource_id=user.id,
        details={"email": user.email, "sessions_ended": count},
    )  # fmt: skip
    db.commit()
    return count


def set_manual_roles(db: Session, principal: Principal, user_id: uuid.UUID, codes: Iterable[str]) -> User:
    """Replace the roles assigned here. Roles that come from Entra groups are left alone."""
    _not_self(principal, user_id)
    wanted = set(codes)
    if unknown := wanted - ROLE_CODES:
        raise Unprocessable(f"Unknown role: {', '.join(sorted(unknown))}.")
    user = get_user(db, user_id, lock=True)
    _not_emergency(user)
    current = {a.role.code: a for a in user.assignments if a.source == "manual"}
    removed, added = current.keys() - wanted, wanted - current.keys()
    if not removed and not added:
        return user
    for code in removed:
        user.assignments.remove(current[code])
    for role in db.scalars(select(Role).where(Role.code.in_(added))):
        user.assignments.append(UserRole(role=role, source="manual", granted_by=principal.user_id))
    db.flush()
    if "platform_admin" in removed:
        _guard_last_admin(db, user)
    record(
        db, principal, "user.roles_change", resource_type="user", resource_id=user.id,
        details={"email": user.email, "added": sorted(added), "removed": sorted(removed)},
    )  # fmt: skip
    notifications.notify(
        db,
        [user.id],
        title="Your roles changed",
        body=f"{principal.display_name} updated the roles on your account.",
        link="/profile",
    )
    db.commit()
    return user


def list_roles(db: Session) -> list[tuple[Role, int]]:
    counts = dict(
        db.execute(select(UserRole.role_id, func.count(UserRole.user_id.distinct())).group_by(UserRole.role_id)).all()
    )
    order = {r.code: i for i, r in enumerate(ROLES)}
    roles = sorted(db.scalars(select(Role)), key=lambda r: order.get(r.code, 99))
    return [(r, counts.get(r.id, 0)) for r in roles]


def search_users(db: Session, q: str, limit: int) -> list[User]:
    return list(
        db.scalars(
            select(User)
            .where(or_(User.email.icontains(q, autoescape=True), User.display_name.icontains(q, autoescape=True)))
            .order_by(User.display_name)
            .limit(limit)
        )
    )


def count_users(db: Session) -> tuple[int, int]:
    row = db.execute(select(func.count(), func.count().filter(User.is_active)).select_from(User)).one()
    return row[0], row[1]


def seed_roles(db: Session) -> None:
    """Bring roles and permissions in line with domain.py. Safe to run on every deployment."""
    perms = {p.code: p for p in db.scalars(select(Permission))}
    for code, description in PERMISSIONS.items():
        if code not in perms:
            perms[code] = Permission(code=code)
            db.add(perms[code])
        perms[code].description = description
    for code in perms.keys() - PERMISSIONS.keys():
        db.delete(perms.pop(code))
    db.flush()
    roles = {r.code: r for r in db.scalars(select(Role))}
    for spec in ROLES:
        role = roles.get(spec.code) or Role(code=spec.code, is_system=True)
        role.name, role.description = spec.name, spec.description
        db.add(role)
        db.flush()
        db.execute(delete(RolePermission).where(RolePermission.role_id == role.id))
        db.add_all(RolePermission(role_id=role.id, permission_id=perms[c].id) for c in spec.permissions)
    db.flush()
