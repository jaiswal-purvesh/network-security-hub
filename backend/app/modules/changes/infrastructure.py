import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    LargeBinary,
    Sequence,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base, Timestamps, UuidPk
from app.modules.changes.domain import (
    CHANGE_TYPES,
    DEPLOYMENT_STATUSES,
    KINDS,
    OPEN_DEPLOYMENTS,
    PRIORITIES,
    PROTOCOLS,
    STAGES,
    STATUSES,
)
from app.modules.firewalls.infrastructure import Scope
from app.modules.identity.infrastructure import User

Names = ARRAY(Text)


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class BusinessApplication(UuidPk, Timestamps, Base):
    """An application and the person who answers for it."""

    __tablename__ = "business_applications"
    __table_args__ = (Index("uq_business_applications_name_lower", text("lower(name)"), unique=True),)

    name: Mapped[str] = mapped_column(String(100))
    description: Mapped[str] = mapped_column(String(500), default="", server_default="")
    owner_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default="true")
    revision: Mapped[int] = mapped_column(default=1, server_default="1")

    owner: Mapped[User] = relationship(lazy="joined")


class StageSetting(Base):
    """How an approval stage works for requests submitted from now on."""

    __tablename__ = "change_stage_settings"
    __table_args__ = (
        CheckConstraint(_in("code", STAGES), name="code"),
        CheckConstraint("due_hours BETWEEN 1 AND 720 AND emergency_due_hours BETWEEN 1 AND 720", name="hours"),
    )

    code: Mapped[str] = mapped_column(String(30), primary_key=True)
    name: Mapped[str] = mapped_column(String(60))
    position: Mapped[int]
    enabled: Mapped[bool] = mapped_column(default=True, server_default="true")
    # Entra group whose members decide. None: everyone with the permission to approve changes.
    group_id: Mapped[str | None] = mapped_column(String(100))
    # Entra group that may decide as well once the stage is overdue or was escalated.
    escalation_group_id: Mapped[str | None] = mapped_column(String(100))
    due_hours: Mapped[int] = mapped_column(default=48, server_default="48")
    emergency_due_hours: Mapped[int] = mapped_column(default=4, server_default="4")
    # For an emergency: decide before the deployment, or review it afterwards.
    emergency_timing: Mapped[str] = mapped_column(String(10), default="before", server_default="before")
    revision: Mapped[int] = mapped_column(default=1, server_default="1")


class ChangeRequest(UuidPk, Timestamps, Base):
    __tablename__ = "change_requests"
    __table_args__ = (
        CheckConstraint(_in("status", STATUSES), name="status"),
        CheckConstraint(_in("change_type", CHANGE_TYPES), name="change_type"),
        CheckConstraint(_in("priority", PRIORITIES), name="priority"),
        CheckConstraint(f"protocol IS NULL OR {_in('protocol', PROTOCOLS)}", name="protocol"),
        CheckConstraint("(change_type = 'add') = (rule_id IS NULL)", name="existing_rule"),
        CheckConstraint("data_origin IN ('live', 'simulated', 'demo')", name="data_origin"),
        Index("ix_change_requests_created_at_id", "created_at", "id"),
        Index("ix_change_requests_status", "status"),
    )

    number: Mapped[int] = mapped_column(
        Sequence("change_number"), server_default=text("nextval('change_number')"), unique=True
    )
    requester_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), index=True)
    status: Mapped[str] = mapped_column(String(20), default="draft")
    change_type: Mapped[str] = mapped_column(String(10))
    emergency: Mapped[bool] = mapped_column(default=False, server_default="false")
    priority: Mapped[str] = mapped_column(String(10), default="normal")

    application_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("business_applications.id"))
    environment: Mapped[str] = mapped_column(String(20))
    sources: Mapped[list[str]] = mapped_column(Names, default=list, server_default="{}")
    destinations: Mapped[list[str]] = mapped_column(Names, default=list, server_default="{}")
    protocol: Mapped[str | None] = mapped_column(String(10))
    ports: Mapped[str] = mapped_column(String(200), default="", server_default="")
    applications: Mapped[list[str]] = mapped_column(Names, default=list, server_default="{}")  # App-ID names
    source_zones: Mapped[list[str]] = mapped_column(Names, default=list, server_default="{}")
    destination_zones: Mapped[list[str]] = mapped_column(Names, default=list, server_default="{}")

    scope_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scopes.id"), index=True)
    # Serial numbers, when only some firewalls of the device group get the rule.
    targets: Mapped[list[str]] = mapped_column(Names, default=list, server_default="{}")
    # The rule to change, and what it looked like when the request was submitted.
    rule_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("policy_rules.id"), index=True)
    rule_fingerprint: Mapped[str | None] = mapped_column(String(64))
    # The rule this change made, once the Hub has read it back.
    made_rule_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("policy_rules.id", ondelete="SET NULL"))

    business_justification: Mapped[str] = mapped_column(Text, default="")
    implementation_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_on: Mapped[date | None] = mapped_column(Date)
    implementation_plan: Mapped[str] = mapped_column(Text, default="")
    rollback_plan: Mapped[str] = mapped_column(Text, default="")
    ticket: Mapped[str | None] = mapped_column(String(20))

    # Goes up with each submission. Approvals belong to one round.
    round: Mapped[int] = mapped_column(default=0, server_default="0")
    validation: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default="[]")
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    data_origin: Mapped[str] = mapped_column(String(20))
    revision: Mapped[int] = mapped_column(default=1, server_default="1")

    requester: Mapped[User] = relationship(foreign_keys=[requester_id], lazy="joined")
    application: Mapped[BusinessApplication] = relationship(lazy="joined")
    scope: Mapped[Scope] = relationship(lazy="joined")
    stages: Mapped[list["ChangeStage"]] = relationship(
        order_by="(ChangeStage.round, ChangeStage.position)", lazy="selectin"
    )
    deployments: Mapped[list["ChangeDeployment"]] = relationship(
        order_by="ChangeDeployment.number", lazy="selectin", back_populates="change"
    )

    @property
    def code(self) -> str:
        return f"FCR-{self.number:06}"

    @property
    def current_stages(self) -> list["ChangeStage"]:
        return [s for s in self.stages if s.round == self.round]


class ChangeStage(UuidPk, Base):
    """One approval of one submission. A decision is final: a trigger refuses to change it."""

    __tablename__ = "change_stages"
    __table_args__ = (
        UniqueConstraint("change_id", "round", "code"),
        CheckConstraint("status IN ('waiting', 'pending', 'approved', 'rejected', 'withdrawn')", name="status"),
        CheckConstraint("timing IN ('before', 'after')", name="timing"),
        CheckConstraint(
            "(status IN ('approved', 'rejected')) = (decided_by_id IS NOT NULL AND decided_at IS NOT NULL)",
            name="decision",
        ),
        Index("ix_change_stages_status_due_at", "status", "due_at"),
    )

    change_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("change_requests.id"))
    round: Mapped[int]
    code: Mapped[str] = mapped_column(String(30))
    name: Mapped[str] = mapped_column(String(60))
    position: Mapped[int]
    timing: Mapped[str] = mapped_column(String(10))
    # Who decides: one person, the members of a group, or everyone with the permission.
    approver_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    group_id: Mapped[str | None] = mapped_column(String(100))
    escalation_group_id: Mapped[str | None] = mapped_column(String(100))
    hours: Mapped[int]

    status: Mapped[str] = mapped_column(String(10), default="waiting")
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    escalated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decided_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    comment: Mapped[str] = mapped_column(Text, default="", server_default="")
    # What was approved. A deployment needs the same value.
    content_hash: Mapped[str | None] = mapped_column(String(64))

    approver: Mapped[User | None] = relationship(foreign_keys=[approver_id], lazy="joined")
    decided_by: Mapped[User | None] = relationship(foreign_keys=[decided_by_id], lazy="joined")


class ChangeEvent(UuidPk, Base):
    """The history of a request. Rows can only be added."""

    __tablename__ = "change_events"
    __table_args__ = (Index("ix_change_events_change_at", "change_id", "at"),)

    change_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("change_requests.id"))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    kind: Mapped[str] = mapped_column(String(30))
    actor: Mapped[str | None] = mapped_column(String(200))  # None for the Hub itself
    comment: Mapped[str] = mapped_column(Text, default="", server_default="")
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    audit_seq: Mapped[int | None]  # the entry in the audit log about the same thing

    # Never read. It tells SQLAlchemy to write the request before its history.
    change: Mapped[ChangeRequest] = relationship()


class ChangeDeployment(UuidPk, Base):
    """One attempt to put a change on the firewalls, or to take it back."""

    __tablename__ = "change_deployments"
    __table_args__ = (
        UniqueConstraint("change_id", "number"),
        CheckConstraint(_in("kind", KINDS), name="kind"),
        CheckConstraint(_in("status", DEPLOYMENT_STATUSES), name="status"),
        # The four-eyes rule and the proof of success, whatever the application does.
        CheckConstraint("released_by_id IS NULL OR released_by_id <> prepared_by_id", name="two_people"),
        CheckConstraint(
            "status NOT IN ('released', 'running', 'succeeded') OR released_by_id IS NOT NULL", name="released"
        ),
        CheckConstraint("status <> 'succeeded' OR verified_at IS NOT NULL", name="verified"),
        Index(
            "uq_change_deployments_open", "change_id", unique=True,
            postgresql_where=text(_in("status", OPEN_DEPLOYMENTS)),
        ),
    )  # fmt: skip

    change_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("change_requests.id"))
    number: Mapped[int]
    kind: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(20), default="preparing")
    reason: Mapped[str] = mapped_column(Text, default="", server_default="")  # why it is where it is
    # The exact steps, the rule before and after, and the hash that the second person confirms.
    plan: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    plan_hash: Mapped[str | None] = mapped_column(String(64))
    checks: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default="[]")
    prepared_by_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    prepared_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    released_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    released_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Set right before the commit is asked for. From then on something may have changed.
    commit_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    actual: Mapped[dict[str, Any] | None] = mapped_column(JSONB)  # the rule as read back
    comparison: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    firewalls: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default="[]")
    # All rules and objects of the system right before the change, compressed. For people, not for restoring.
    snapshot: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)
    snapshot_sha256: Mapped[str | None] = mapped_column(String(64))

    change: Mapped[ChangeRequest] = relationship(back_populates="deployments")
    prepared_by: Mapped[User] = relationship(foreign_keys=[prepared_by_id], lazy="joined")
    released_by: Mapped[User | None] = relationship(foreign_keys=[released_by_id], lazy="joined")
    steps: Mapped[list["ChangeStep"]] = relationship(order_by="ChangeStep.number", lazy="selectin")


class ChangeStep(UuidPk, Base):
    """The deployment log. Rows can only be added."""

    __tablename__ = "change_steps"
    __table_args__ = (
        UniqueConstraint("deployment_id", "number"),
        CheckConstraint("status IN ('ok', 'warning', 'failed', 'info')", name="status"),
    )

    deployment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("change_deployments.id"))
    number: Mapped[int]
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    status: Mapped[str] = mapped_column(String(10))
    title: Mapped[str] = mapped_column(String(300))
    detail: Mapped[str] = mapped_column(Text, default="", server_default="")
