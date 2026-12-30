import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base, UuidPk
from app.modules.integrations.infrastructure import Integration


class SyncJob(UuidPk, Base):
    __tablename__ = "sync_jobs"
    __table_args__ = (
        CheckConstraint("status IN ('queued', 'running', 'succeeded', 'failed')", name="status"),
        CheckConstraint("trigger IN ('manual', 'schedule', 'retry')", name="trigger"),
        Index("ix_sync_jobs_created_at_id", "created_at", "id"),
        Index("ix_sync_jobs_integration_created", "integration_id", "job_type", "created_at"),
        # The database itself refuses a second copy of a job that is still waiting or running.
        Index(
            "uq_sync_jobs_active", "job_type", "integration_id",
            unique=True, postgresql_nulls_not_distinct=True,
            postgresql_where=text("status IN ('queued', 'running')"),
        ),
    )  # fmt: skip

    job_type: Mapped[str] = mapped_column(String(50))
    integration_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("integrations.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(20), default="queued")
    trigger: Mapped[str] = mapped_column(String(20), default="manual")
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    result: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    error: Mapped[str | None] = mapped_column(String(1000))
    attempt: Mapped[int] = mapped_column(default=1, server_default="1")
    # Set on a failure that may pass, so the schedule tries again soon.
    retryable: Mapped[bool] = mapped_column(default=False, server_default="false")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    integration: Mapped[Integration | None] = relationship(lazy="joined")
