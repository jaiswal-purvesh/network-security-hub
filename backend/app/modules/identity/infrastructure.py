import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base, Timestamps, UuidPk


class User(UuidPk, Timestamps, Base):
    __tablename__ = "users"
    # The provider's tenant and object id identify a person. An email address can be reassigned.
    __table_args__ = (
        UniqueConstraint("tenant_id", "subject"),
        Index("ix_users_created_at_id", "created_at", "id"),
        CheckConstraint("subject <> ''", name="subject_not_empty"),
    )

    tenant_id: Mapped[str] = mapped_column(String(100))
    subject: Mapped[str] = mapped_column(String(255))
    email: Mapped[str] = mapped_column(String(320), index=True)
    display_name: Mapped[str] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(default=True, server_default="true")
    # Entra group ids from the latest sign-in. They decide which device groups the user sees.
    groups: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list, server_default="{}")
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    assignments: Mapped[list["UserRole"]] = relationship(
        foreign_keys="UserRole.user_id", cascade="all, delete-orphan", lazy="selectin"
    )


class Permission(UuidPk, Base):
    __tablename__ = "permissions"

    code: Mapped[str] = mapped_column(String(100), unique=True)
    description: Mapped[str] = mapped_column(String(500))


class RolePermission(Base):
    __tablename__ = "role_permissions"

    role_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True)
    permission_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True)


class Role(UuidPk, Timestamps, Base):
    __tablename__ = "roles"

    code: Mapped[str] = mapped_column(String(50), unique=True)
    name: Mapped[str] = mapped_column(String(100))
    description: Mapped[str] = mapped_column(String(500))
    is_system: Mapped[bool] = mapped_column(default=True, server_default="true")

    permissions: Mapped[list[Permission]] = relationship(secondary="role_permissions", lazy="selectin")


class UserRole(UuidPk, Base):
    """A role held by a user. Scope is always global until device groups exist (Phase 3)."""

    __tablename__ = "user_roles"
    __table_args__ = (
        UniqueConstraint("user_id", "role_id", "source", "scope_type", "scope_id", postgresql_nulls_not_distinct=True),
        CheckConstraint("source IN ('entra', 'manual')", name="source"),
        CheckConstraint("(scope_type = 'global') = (scope_id IS NULL)", name="scope"),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    role_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("roles.id", ondelete="RESTRICT"), index=True)
    source: Mapped[str] = mapped_column(String(20))
    scope_type: Mapped[str] = mapped_column(String(30), default="global", server_default="global")
    scope_id: Mapped[uuid.UUID | None]
    granted_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    role: Mapped[Role] = relationship(lazy="selectin")


class UserSession(UuidPk, Base):
    """Server-side session. Only a hash of the cookie value is stored."""

    __tablename__ = "user_sessions"

    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # "entra" or "emergency".
    method: Mapped[str] = mapped_column(String(20), default="entra", server_default="entra")
    # The latest multi-factor check in this session that was made for a sensitive action.
    mfa_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ip_address: Mapped[str | None] = mapped_column(String(45))
    user_agent: Mapped[str | None] = mapped_column(String(300))


class EmergencyAccount(Base):
    """Sign-in for the day Entra ID is down. Rows are created on the server; the API can only count attempts."""

    __tablename__ = "emergency_accounts"

    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    username: Mapped[str] = mapped_column(String(50), unique=True)
    password_hash: Mapped[str] = mapped_column(String(300))
    totp_secret: Mapped[str] = mapped_column(String(300))  # encrypted with NSH_EMERGENCY_KEY
    # The last accepted time step. A code works once.
    last_step: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    failed_attempts: Mapped[int] = mapped_column(default=0, server_default="0")
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    user: Mapped[User] = relationship(lazy="joined")
