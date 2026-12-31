"""Emergency sign-in: password and authenticator app, for the day Entra ID is down.

Off unless NSH_EMERGENCY_SIGN_IN is set on the server. Accounts are made with the command line on the server and
the owner database account; the web application has no right to create one or to change a password.
"""

import base64
import hashlib
import hmac
import secrets
import struct
import threading
import uuid
from datetime import timedelta
from urllib.parse import quote

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.db import utcnow
from app.core.errors import Conflict, NotAuthenticated, NotFound, Unprocessable
from app.modules.audit import application as audit
from app.modules.identity import application as identity
from app.modules.identity.domain import EMERGENCY_TENANT, Principal
from app.modules.identity.infrastructure import EmergencyAccount, Role, User, UserRole
from app.modules.notifications import application as notifications

MOST_ACCOUNTS = 2
_ATTEMPTS, _LOCK = 5, timedelta(minutes=15)
_STEP = 30
# Each hash takes 64 MB on purpose. One at a time, so that many attempts cannot exhaust the memory.
_one_hash = threading.Lock()
_FAILED = "The sign-in did not work. After five failed attempts the account is locked for 15 minutes."


# -- secrets


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    with _one_hash:
        digest = hashlib.scrypt(password.encode(), salt=salt, n=2**16, r=8, p=2, maxmem=2**27 + 2**20, dklen=32)
    return f"{base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def password_matches(password: str, stored: str) -> bool:
    salt = base64.b64decode(stored.split("$", 1)[0])
    return hmac.compare_digest(hash_password(password, salt), stored)


# Compared against when the account does not exist, so that both cases take the same time.
_NOBODY = f"{base64.b64encode(bytes(16)).decode()}${base64.b64encode(bytes(32)).decode()}"


def totp(secret: str, step: int) -> str:
    """RFC 6238: SHA-1, 30 seconds, 6 digits. What every authenticator app understands."""
    key = base64.b32decode(secret)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06}"


def _matching_step(secret: str, code: str, after: int) -> int | None:
    """The step this code belongs to: now, or one step off for a clock that is slightly wrong. Never a used one."""
    now = int(utcnow().timestamp()) // _STEP
    found = None
    for step in (now - 1, now, now + 1):
        if hmac.compare_digest(totp(secret, step), code) and step > after:
            found = step
    return found


def _box(settings: Settings) -> Fernet:
    key = settings.emergency_key.get_secret_value()
    if len(key) < 32:
        raise Unprocessable("NSH_EMERGENCY_KEY is missing or shorter than 32 characters.")
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"nsh-emergency:" + key.encode()).digest()))


# -- sign-in


def _verify(db: Session, settings: Settings, username: str, password: str, code: str) -> EmergencyAccount | None:
    """Counts a failure and commits it before it answers."""
    now = utcnow()
    account = db.scalar(
        select(EmergencyAccount).where(EmergencyAccount.username == username.strip().lower())
        .with_for_update(of=EmergencyAccount)
    )  # fmt: skip
    password_ok = password_matches(password, account.password_hash if account else _NOBODY)
    if account is None:
        return None
    if account.locked_until and account.locked_until > now:
        return None
    try:
        secret = _box(settings).decrypt(account.totp_secret.encode()).decode()
    except InvalidToken as exc:
        raise Unprocessable("The authenticator secret cannot be read: NSH_EMERGENCY_KEY has changed.") from exc
    step = _matching_step(secret, code, account.last_step)
    if not password_ok or step is None or not account.user.is_active:
        account.failed_attempts += 1
        if account.failed_attempts >= _ATTEMPTS:
            account.failed_attempts, account.locked_until = 0, now + _LOCK
            notifications.notify(
                db, identity.admin_ids(db), title=f"Emergency account {account.username} is locked",
                body=f"Five wrong sign-ins in a row. It opens again by itself in {_LOCK.seconds // 60} minutes.",
                severity="critical", link="/administration/audit",
            )  # fmt: skip
        return None
    account.last_step, account.failed_attempts, account.locked_until = step, 0, None
    account.last_used_at = now
    return account


def sign_in(
    db: Session, settings: Settings, username: str, password: str, code: str, *, ip: str | None, user_agent: str | None
) -> str:
    if not settings.emergency_sign_in:
        raise NotFound("Not found")
    account = _verify(db, settings, username, password, code)
    if account is None:
        known = db.scalar(select(EmergencyAccount).where(EmergencyAccount.username == username.strip().lower()))
        audit.record(
            db, action="auth.emergency_sign_in", outcome="denied", actor_id=known.user_id if known else None,
            # What was typed is not recorded when it is not an account: it could be a password.
            actor_label=known.user.email if known else "unknown",
            details={"locked": bool(known and known.locked_until and known.locked_until > utcnow())}, ip_address=ip,
        )  # fmt: skip
        db.commit()
        raise NotAuthenticated(_FAILED, code="emergency_failed")
    user = account.user
    user.last_login_at = utcnow()
    lifetime = timedelta(minutes=settings.emergency_session_minutes)
    token = identity.open_session(db, user, lifetime, ip=ip, user_agent=user_agent, method="emergency")
    audit.record(
        db, action="auth.emergency_sign_in", actor_id=user.id, actor_label=user.email, details={}, ip_address=ip
    )
    notifications.notify(
        db, identity.admin_ids(db), title=f"Emergency sign-in: {user.display_name}", severity="critical",
        body=f"The emergency account {account.username} signed in from {ip or 'an unknown address'}. "
        "If nobody told you about it, end the session and check the audit log now.",
        link="/administration/audit",
    )  # fmt: skip
    db.commit()
    return token


def confirm(db: Session, settings: Settings, principal: Principal, password: str, code: str) -> None:
    """The fresh check for a sensitive action inside an emergency session."""
    account = db.get(EmergencyAccount, principal.user_id)
    if principal.method != "emergency" or account is None:
        raise NotFound("Not found")
    if _verify(db, settings, account.username, password, code) is None:
        identity.record(db, principal, "auth.mfa_confirm", outcome="denied", details={"reason": "emergency_failed"})
        db.commit()
        raise Unprocessable(_FAILED, code="emergency_failed")
    identity.mark_confirmed(db, principal)


def accounts(db: Session) -> list[EmergencyAccount]:
    return list(db.scalars(select(EmergencyAccount).order_by(EmergencyAccount.username)))


# -- on the server, with the owner account


def create(db: Session, settings: Settings, username: str, name: str) -> tuple[str, str]:
    """Returns the password and the authenticator secret. They are shown once and stored nowhere readable."""
    username = username.strip().lower()
    if not (3 <= len(username) <= 50 and username.replace("-", "").replace(".", "").isalnum()):
        raise Unprocessable("The user name needs 3 to 50 letters, digits, dots or dashes.")
    existing = accounts(db)
    if any(a.username == username for a in existing):
        raise Conflict(f"{username} exists. Use emergency-reset for a new password.")
    if len(existing) >= MOST_ACCOUNTS:
        raise Conflict(f"There are already {MOST_ACCOUNTS} emergency accounts.")
    user = db.scalar(select(User).where(User.tenant_id == EMERGENCY_TENANT, User.subject == username))
    if user is None:
        user = User(id=uuid.uuid4(), tenant_id=EMERGENCY_TENANT, subject=username, email="", display_name="")
        db.add(user)
        role = db.scalars(select(Role).where(Role.code == "platform_admin")).one()
        user.assignments.append(UserRole(role=role, source="manual"))
    user.email, user.display_name, user.is_active = f"emergency:{username}", f"{name.strip()} (emergency)", True
    db.flush()
    account = EmergencyAccount(user_id=user.id, username=username, password_hash="", totp_secret="")
    db.add(account)
    result = _new_secrets(settings, account)
    _record(db, user, "emergency.create")
    return result


def reset(db: Session, settings: Settings, username: str) -> tuple[str, str]:
    account = _named(db, username)
    result = _new_secrets(settings, account)
    account.failed_attempts, account.locked_until, account.last_step = 0, None, 0
    _record(db, account.user, "emergency.reset")
    return result


def remove(db: Session, username: str) -> None:
    account = _named(db, username)
    account.user.is_active = False  # the user stays, because the audit log names it
    _record(db, account.user, "emergency.remove")
    db.delete(account)


def _named(db: Session, username: str) -> EmergencyAccount:
    found = db.scalar(select(EmergencyAccount).where(EmergencyAccount.username == username.strip().lower()))
    if found is None:
        raise NotFound(f"There is no emergency account named {username}.")
    return found


def _new_secrets(settings: Settings, account: EmergencyAccount) -> tuple[str, str]:
    # 5 groups of 5 characters without look-alikes: about 122 bits, and still possible to type.
    letters = "abcdefghjkmnpqrstuvwxyz23456789"
    password = "-".join("".join(secrets.choice(letters) for _ in range(5)) for _ in range(5))
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    account.password_hash = hash_password(password)
    account.totp_secret = _box(settings).encrypt(secret.encode()).decode()
    return password, secret


def otpauth_uri(username: str, secret: str) -> str:
    label = quote(f"Network Security Hub:{username}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote('Network Security Hub')}"


def _record(db: Session, user: User, action: str) -> None:
    audit.record(
        db, action=action, actor_id=None, actor_label="server", resource_type="user", resource_id=user.id,
        details={"account": user.email},
    )  # fmt: skip
