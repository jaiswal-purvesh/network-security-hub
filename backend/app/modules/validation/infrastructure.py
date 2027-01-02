import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base, UuidPk
from app.modules.identity.infrastructure import User


class StandardsVersion(Base):
    """The network standards. Every change is a new version, and the old ones stay."""

    __tablename__ = "network_standards"

    version: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    content: Mapped[dict[str, Any]] = mapped_column(JSONB)
    comment: Mapped[str] = mapped_column(Text, default="", server_default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    created_by_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))

    created_by: Mapped[User] = relationship(lazy="joined")


class RuleValidation(UuidPk, Base):
    """The report about one network rule. A new one is written when the result differs from the last."""

    __tablename__ = "rule_validations"
    __table_args__ = (
        CheckConstraint("status IN ('pass', 'fail', 'warning', 'unverified')", name="status"),
        CheckConstraint("path_status IN ('complete', 'none', 'unknown')", name="path_status"),
        Index("ix_rule_validations_rule_at", "rule_id", "at"),
    )

    rule_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("ticket_rules.id", ondelete="CASCADE"))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # The last time the same result came out.
    confirmed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    rule_digest: Mapped[str] = mapped_column(String(64))
    standards_version: Mapped[int]
    status: Mapped[str] = mapped_column(String(20))
    path_status: Mapped[str] = mapped_column(String(20))
    results: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)
    paths: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)
