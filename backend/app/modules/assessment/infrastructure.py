import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    ARRAY,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Sequence,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base, UuidPk
from app.modules.identity.infrastructure import User
from app.modules.policies.infrastructure import PolicyRule

STATUSES = (
    "open", "under_review", "remediation_requested", "exception_requested", "accepted", "fixed", "closed",
)  # fmt: skip
# Work that somebody still has to do.
ACTIVE = ("open", "under_review", "remediation_requested", "exception_requested")
_SEVERITY = "severity IN ('critical', 'high', 'medium', 'low', 'info')"


class CheckSetting(Base):
    """What an administrator changed about a check. Without a row the defaults in the code apply."""

    __tablename__ = "assessment_checks"
    __table_args__ = (CheckConstraint(_SEVERITY, name="severity"),)

    code: Mapped[str] = mapped_column(String(50), primary_key=True)
    enabled: Mapped[bool]
    severity: Mapped[str] = mapped_column(String(10))
    params: Mapped[dict[str, Any]] = mapped_column(JSONB)
    revision: Mapped[int] = mapped_column(default=1, server_default="1")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Finding(UuidPk, Base):
    __tablename__ = "findings"
    __table_args__ = (
        # One problem on one rule is one finding, however often it is seen.
        UniqueConstraint("rule_id", "check_code"),
        CheckConstraint(_SEVERITY, name="severity"),
        CheckConstraint(f"status IN ({', '.join(repr(s) for s in STATUSES)})", name="status"),
        CheckConstraint("status <> 'accepted' OR exception_until IS NOT NULL", name="exception_has_an_end"),
        Index("ix_findings_sort_key_id", "sort_key", "id"),
    )

    number: Mapped[int] = mapped_column(Sequence("finding_number"), server_default=text("nextval('finding_number')"))
    rule_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("policy_rules.id", ondelete="CASCADE"))
    check_code: Mapped[str] = mapped_column(String(50), index=True)
    severity: Mapped[str] = mapped_column(String(10))
    sort_key: Mapped[str] = mapped_column(String(30, collation="C"))  # the worst first, then the oldest
    reason: Mapped[str] = mapped_column(Text)
    evidence: Mapped[list[list[str]]] = mapped_column(JSONB)
    rule_digest: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(30), default="open", index=True)
    detected: Mapped[bool]  # by the latest assessment
    first_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    occurrences: Mapped[int] = mapped_column(Integer, default=1)  # how often it appeared, counting returns
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    ticket: Mapped[str | None] = mapped_column(String(100))
    due_on: Mapped[date | None] = mapped_column(Date)
    exception_reason: Mapped[str | None] = mapped_column(Text)
    exception_until: Mapped[date | None] = mapped_column(Date)
    exception_requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    exception_approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    revision: Mapped[int] = mapped_column(default=1, server_default="1")

    rule: Mapped[PolicyRule] = relationship(lazy="joined")
    assignee: Mapped[User | None] = relationship(foreign_keys=[assignee_id], lazy="joined")
    requester: Mapped[User | None] = relationship(foreign_keys=[exception_requested_by], lazy="joined")
    approver: Mapped[User | None] = relationship(foreign_keys=[exception_approved_by], lazy="joined")

    @property
    def code(self) -> str:
        return f"FND-{self.number:05}"


class FindingEvent(UuidPk, Base):
    """The history of a finding. The application account may add rows, and can neither change nor delete them."""

    __tablename__ = "finding_events"
    __table_args__ = (Index("ix_finding_events_finding_at", "finding_id", "at"),)

    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    kind: Mapped[str] = mapped_column(String(30))
    actor: Mapped[str | None] = mapped_column(String(200))  # None for the assessment itself
    comment: Mapped[str] = mapped_column(Text, default="", server_default="")
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")

    # Never read. It tells SQLAlchemy to write the finding before its history.
    finding: Mapped[Finding] = relationship()


class AssessmentRun(UuidPk, Base):
    __tablename__ = "assessment_runs"

    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    finished_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # The numbers of that moment, for the trend.
    metrics: Mapped[dict[str, Any]] = mapped_column(JSONB)


class RuleUsageState(Base):
    """What the counters proved at the latest assessment. One row for each current rule."""

    __tablename__ = "rule_usage_states"

    rule_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("policy_rules.id", ondelete="CASCADE"), primary_key=True)
    state: Mapped[str] = mapped_column(String(20))
    last_hit_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    idle_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    counting_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    complete: Mapped[bool]
    missing: Mapped[list[str]] = mapped_column(ARRAY(Text))
    logs_traffic: Mapped[bool]
    assessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
