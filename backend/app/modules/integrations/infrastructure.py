import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base, Timestamps, UuidPk


class Integration(UuidPk, Timestamps, Base):
    __tablename__ = "integrations"
    __table_args__ = (
        CheckConstraint("status IN ('not_connected', 'connected', 'error', 'disabled')", name="status"),
        CheckConstraint("verification IN ('unverified', 'verified')", name="verification"),
        CheckConstraint("data_origin IN ('live', 'simulated', 'demo')", name="data_origin"),
        CheckConstraint("sign_in IS NULL OR sign_in IN ('oauth', 'basic')", name="sign_in"),
        CheckConstraint(
            "sync_interval_minutes = 0 OR sync_interval_minutes BETWEEN 15 AND 1440", name="sync_interval_minutes"
        ),
        Index("uq_integrations_name_lower", text("lower(name)"), unique=True),
    )

    name: Mapped[str] = mapped_column(String(100))
    type: Mapped[str] = mapped_column(String(30), index=True)
    base_url: Mapped[str | None] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(String(500), default="", server_default="")
    status: Mapped[str] = mapped_column(String(20), default="not_connected")
    status_detail: Mapped[str | None] = mapped_column(String(500))
    verification: Mapped[str] = mapped_column(String(20), default="unverified")
    data_origin: Mapped[str] = mapped_column(String(20), default="live")
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # 0 means only by hand.
    sync_interval_minutes: Mapped[int] = mapped_column(default=60, server_default="60")
    # None: at the next opportunity, or never when the interval is 0.
    next_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Public certificate of a private certificate authority. Not a secret.
    ca_certificate: Mapped[str | None] = mapped_column(Text)
    # How to sign in where a system offers more than one way. The account name is with the credential.
    sign_in: Mapped[str | None] = mapped_column(String(10))
    version: Mapped[int] = mapped_column(default=1, server_default="1")
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    credentials: Mapped[list["CredentialReference"]] = relationship(
        cascade="all, delete-orphan", lazy="selectin", order_by="CredentialReference.created_at"
    )

    __mapper_args__ = {"version_id_col": version}

    def credential(self, purpose: str) -> "CredentialReference | None":
        return next((c for c in self.credentials if c.purpose == purpose), None)


class CredentialReference(UuidPk, Timestamps, Base):
    """Points at a secret in the vault. The secret itself is never stored here."""

    __tablename__ = "integration_credentials_references"
    __table_args__ = (
        UniqueConstraint("integration_id", "purpose"),
        CheckConstraint("purpose IN ('read', 'write')", name="purpose"),
        CheckConstraint("vault_provider IN ('azure_key_vault')", name="vault_provider"),
    )

    integration_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("integrations.id", ondelete="CASCADE"))
    purpose: Mapped[str] = mapped_column(String(10))
    vault_provider: Mapped[str] = mapped_column(String(30), default="azure_key_vault")
    # The account the secret belongs to. For Panorama only with a write credential: the Hub tells its own work by it.
    # For ServiceNow the user name or the client id.
    account_name: Mapped[str | None] = mapped_column(String(63))
    vault_name: Mapped[str] = mapped_column(String(100))
    secret_name: Mapped[str] = mapped_column(String(127))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
