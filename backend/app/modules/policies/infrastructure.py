import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY, INT4MULTIRANGE, JSONB, NUMMULTIRANGE, Range
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base, UuidPk
from app.modules.firewalls.infrastructure import InventoryColumns, Scope
from app.modules.integrations.infrastructure import Integration

Names = ARRAY(Text)


class PolicyRule(UuidPk, InventoryColumns, Base):
    __tablename__ = "policy_rules"
    __table_args__ = (
        UniqueConstraint("scope_id", "kind", "rulebase", "external_id"),
        CheckConstraint("kind IN ('security', 'nat')", name="kind"),
        CheckConstraint("rulebase IN ('pre', 'local', 'post')", name="rulebase"),
        CheckConstraint("data_origin IN ('live', 'simulated', 'demo')", name="data_origin"),
        Index("ix_policy_rules_sort_key_id", "sort_key", "id"),
        Index("ix_policy_rules_source_ranges", "source_ranges", postgresql_using="gist"),
        Index("ix_policy_rules_destination_ranges", "destination_ranges", postgresql_using="gist"),
        Index("ix_policy_rules_port_ranges", "port_ranges", postgresql_using="gist"),
    )

    integration_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("integrations.id", ondelete="CASCADE"), index=True)
    scope_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scopes.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(10))
    rulebase: Mapped[str] = mapped_column(String(10))
    # The vendor's UUID, or "name:" and the rule name on versions without one.
    external_id: Mapped[str] = mapped_column(String(300))
    uuid: Mapped[str | None] = mapped_column(String(40))
    name: Mapped[str] = mapped_column(String(255), index=True)
    position: Mapped[int]
    # The order in which a firewall evaluates its rules. Plain character order, so pages follow the index.
    sort_key: Mapped[str] = mapped_column(Text(collation="C"))
    rule_type: Mapped[str] = mapped_column(String(30))
    source_zones: Mapped[list[str]] = mapped_column(Names)
    sources: Mapped[list[str]] = mapped_column(Names)
    destination_zones: Mapped[list[str]] = mapped_column(Names)
    destinations: Mapped[list[str]] = mapped_column(Names)
    applications: Mapped[list[str]] = mapped_column(Names)
    services: Mapped[list[str]] = mapped_column(Names)
    action: Mapped[str | None] = mapped_column(String(30))
    security_profile: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool]
    description: Mapped[str] = mapped_column(Text, default="")
    tags: Mapped[list[str]] = mapped_column(Names)
    negate_source: Mapped[bool]
    negate_destination: Mapped[bool]
    targets: Mapped[list[str]] = mapped_column(Names)
    target_negate: Mapped[bool]
    translated_sources: Mapped[list[str]] = mapped_column(Names)
    translated_destinations: Mapped[list[str]] = mapped_column(Names)
    translated_port: Mapped[str | None] = mapped_column(String(50))

    # Worked out from the names above, for searching by address and port. A large group makes them long, so they
    # are only loaded on request, and the digest tells whether they have to be written again.
    ranges_digest: Mapped[str] = mapped_column(String(64))
    source_ranges: Mapped[list[Range[Any]]] = mapped_column(NUMMULTIRANGE, deferred=True)
    destination_ranges: Mapped[list[Range[Any]]] = mapped_column(NUMMULTIRANGE, deferred=True)
    port_ranges: Mapped[list[Range[int]]] = mapped_column(INT4MULTIRANGE, deferred=True)
    unresolved_addresses: Mapped[list[str]] = mapped_column(Names)
    unresolved_services: Mapped[list[str]] = mapped_column(Names)

    hit_count: Mapped[int | None] = mapped_column(BigInteger)  # None when no firewall could tell
    last_hit_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # serial number -> {"count", "last", "since", "read"}
    hits: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")

    # Kept by people in the Hub. A synchronisation never touches these.
    owner: Mapped[str | None] = mapped_column(String(200))
    application_name: Mapped[str | None] = mapped_column(String(200))
    expires_on: Mapped[date | None] = mapped_column(Date, index=True)
    business_justification: Mapped[str | None] = mapped_column(Text)
    revision: Mapped[int] = mapped_column(default=1, server_default="1")

    scope: Mapped[Scope] = relationship(lazy="joined")
    integration: Mapped[Integration] = relationship(lazy="joined")


class RuleEvent(UuidPk, Base):
    """What changed on a rule, and when the Hub noticed. Rows are never edited."""

    __tablename__ = "policy_rule_events"
    __table_args__ = (
        CheckConstraint("kind IN ('added', 'changed', 'removed', 'returned', 'details')", name="kind"),
        Index("ix_policy_rule_events_rule_at", "rule_id", "at"),
    )

    rule_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("policy_rules.id", ondelete="CASCADE"))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    kind: Mapped[str] = mapped_column(String(10))
    # field -> {"before", "after"}
    changes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default="{}")
    actor: Mapped[str | None] = mapped_column(String(200))  # None for what a synchronisation found

    # Never read. It tells SQLAlchemy to write the rule before its history.
    rule: Mapped[PolicyRule] = relationship()


class RuleUsageDay(Base):
    """How many hits a rule gained on one day (UTC). Days without a hit have no row."""

    __tablename__ = "policy_rule_usage"

    rule_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("policy_rules.id", ondelete="CASCADE"), primary_key=True)
    day: Mapped[date] = mapped_column(Date, primary_key=True, index=True)
    gained: Mapped[int] = mapped_column(BigInteger)


class PolicyObject(UuidPk, InventoryColumns, Base):
    __tablename__ = "policy_objects"
    __table_args__ = (
        UniqueConstraint("scope_id", "kind", "name"),
        CheckConstraint("kind IN ('address', 'address_group', 'service', 'service_group')", name="kind"),
        CheckConstraint("data_origin IN ('live', 'simulated', 'demo')", name="data_origin"),
        Index("ix_policy_objects_name_id", "name", "id"),
    )

    integration_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("integrations.id", ondelete="CASCADE"), index=True)
    scope_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scopes.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(20))
    name: Mapped[str] = mapped_column(String(255, collation="C"))
    value: Mapped[str] = mapped_column(Text)
    value_type: Mapped[str] = mapped_column(String(20))
    members: Mapped[list[str]] = mapped_column(Names)
    description: Mapped[str] = mapped_column(Text, default="")
    tags: Mapped[list[str]] = mapped_column(Names)

    scope: Mapped[Scope] = relationship(lazy="joined")
    integration: Mapped[Integration] = relationship(lazy="joined")


class PolicyTemplate(UuidPk, InventoryColumns, Base):
    __tablename__ = "policy_templates"
    __table_args__ = (
        UniqueConstraint("integration_id", "kind", "name"),
        CheckConstraint("kind IN ('template', 'template_stack')", name="kind"),
        CheckConstraint("data_origin IN ('live', 'simulated', 'demo')", name="data_origin"),
    )

    integration_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("integrations.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(20))
    name: Mapped[str] = mapped_column(String(255))
    members: Mapped[list[str]] = mapped_column(Names)
    firewalls: Mapped[list[str]] = mapped_column(Names)  # serial numbers
    description: Mapped[str] = mapped_column(Text, default="")

    integration: Mapped[Integration] = relationship(lazy="joined")


class PolicySnapshot(UuidPk, Base):
    """The rules and objects as the system sent them, kept each time they change."""

    __tablename__ = "policy_snapshots"
    __table_args__ = (Index("ix_policy_snapshots_integration_taken", "integration_id", "taken_at"),)

    integration_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("integrations.id", ondelete="CASCADE"))
    taken_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int]
    rules: Mapped[int]
    objects: Mapped[int]
    content: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)  # gzip

    integration: Mapped[Integration] = relationship(lazy="joined")
