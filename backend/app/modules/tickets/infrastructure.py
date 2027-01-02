import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date, datetime
from typing import Any

import httpx
from sqlalchemy import CheckConstraint, Date, DateTime, ForeignKey, Index, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.config import Settings
from app.core.db import Base, Timestamps, UuidPk
from app.core.network import AddressRefused, refuse_internal_address
from app.core.vault import read_secret
from app.modules.identity.infrastructure import User
from app.modules.integrations.infrastructure import Integration
from app.modules.tickets.domain import STATUSES
from connectors.contracts import ConnectorError
from connectors.panos.client import tls_context
from connectors.servicenow.client import ServiceNow, ServiceNowClient

SIMULATOR = ("hub-reader", "simulator-key")  # not a secret: the simulator is open to anyone who can reach it


class Ticket(UuidPk, Timestamps, Base):
    """A requested item from ServiceNow, as last read, and where the work on it stands."""

    __tablename__ = "tickets"
    __table_args__ = (
        UniqueConstraint("integration_id", "number"),
        CheckConstraint(f"status IN ({', '.join(repr(s) for s in STATUSES)})", name="status"),
        CheckConstraint("fetch_state IN ('waiting', 'ok', 'not_found', 'failed')", name="fetch_state"),
        CheckConstraint("data_origin IN ('live', 'simulated', 'demo')", name="data_origin"),
        CheckConstraint("(status = 'on_hold') = (status_before_hold IS NOT NULL)", name="hold"),
        CheckConstraint("status IN ('imported', 'on_hold') OR first_read_at IS NOT NULL", name="was_read"),
        Index("ix_tickets_created_at_id", "created_at", "id"),
        CheckConstraint("validation_state IN ('none', 'waiting', 'done', 'failed')", name="validation_state"),
        Index("ix_tickets_validation_state", "validation_state"),
        Index("ix_tickets_status", "status"),
        Index("ix_tickets_fetch_state", "integration_id", "fetch_state"),
    )

    integration_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("integrations.id"))
    number: Mapped[str] = mapped_column(String(20))
    data_origin: Mapped[str] = mapped_column(String(20))
    status: Mapped[str] = mapped_column(String(30), default="imported")
    status_before_hold: Mapped[str | None] = mapped_column(String(30))
    hold_reason: Mapped[str] = mapped_column(String(500), default="", server_default="")
    added_by_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), index=True)

    fetch_state: Mapped[str] = mapped_column(String(20), default="waiting")
    fetch_error: Mapped[str | None] = mapped_column(String(500))
    fetch_attempts: Mapped[int] = mapped_column(default=0, server_default="0")
    first_read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    sys_id: Mapped[str | None] = mapped_column(String(32))
    source_updated_at: Mapped[str | None] = mapped_column(String(40))
    request_number: Mapped[str] = mapped_column(String(40), default="", server_default="")
    short_description: Mapped[str] = mapped_column(String(500), default="", server_default="")
    servicenow_state: Mapped[str] = mapped_column(String(80), default="", server_default="")
    requested_by: Mapped[str] = mapped_column(String(200), default="", server_default="")
    requested_by_email: Mapped[str] = mapped_column(String(320), default="", server_default="")
    assignment_group: Mapped[str] = mapped_column(String(200), default="", server_default="")
    application: Mapped[str] = mapped_column(String(200), default="", server_default="")
    business_justification: Mapped[str] = mapped_column(Text, default="", server_default="")
    sources: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list, server_default="{}")
    source_network: Mapped[str] = mapped_column(String(200), default="", server_default="")
    destinations: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list, server_default="{}")
    destination_network: Mapped[str] = mapped_column(String(200), default="", server_default="")
    protocol: Mapped[str] = mapped_column(String(60), default="", server_default="")
    ports: Mapped[str] = mapped_column(String(500), default="", server_default="")
    environment: Mapped[str | None] = mapped_column(String(20))
    start_on: Mapped[date | None] = mapped_column(Date)
    end_on: Mapped[date | None] = mapped_column(Date)
    criticality: Mapped[str] = mapped_column(String(60), default="", server_default="")
    additional_requirements: Mapped[str] = mapped_column(Text, default="", server_default="")
    # Needed fields that are empty, and answers the Hub could not understand.
    missing: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list, server_default="{}")
    problems: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list, server_default="{}")
    # Rules that are in the ticket now, and how many of them have to be clarified.
    rule_count: Mapped[int] = mapped_column(default=0, server_default="0")
    rule_trouble: Mapped[int] = mapped_column(default=0, server_default="0")
    # waiting: something changed that the last validation does not know. failed: it broke off.
    validation_state: Mapped[str] = mapped_column(String(10), default="none", server_default="none")
    validation_wanted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    validation_counts: Mapped[dict[str, int]] = mapped_column(JSONB, default=dict, server_default="{}")
    # The answers exactly as ServiceNow showed them.
    original: Mapped[list[dict[str, str]]] = mapped_column(JSONB, default=list, server_default="[]")
    revision: Mapped[int] = mapped_column(default=1, server_default="1")

    integration: Mapped[Integration] = relationship(lazy="joined")
    added_by: Mapped[User] = relationship(lazy="joined")


class TicketRule(UuidPk, Timestamps, Base):
    """One network rule of a ticket. The original answers and the normalised form stand side by side."""

    __tablename__ = "ticket_rules"
    __table_args__ = (
        UniqueConstraint("ticket_id", "number"),
        CheckConstraint("origin IN ('table', 'ticket')", name="origin"),
        CheckConstraint("entry IN ('complete', 'incomplete', 'invalid')", name="entry"),
        CheckConstraint("number > 0", name="number"),
        CheckConstraint("validation_status IN ('pass', 'fail', 'warning', 'unverified')", name="validation_status"),
        CheckConstraint("path_status IN ('complete', 'none', 'unknown')", name="path_status"),
        Index("ix_ticket_rules_fingerprint", "fingerprint"),
    )

    ticket_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"))
    number: Mapped[int]  # inside the ticket. Never given twice
    # A line of a table in the order form, or the fields of the ticket itself.
    origin: Mapped[str] = mapped_column(String(10))
    row_reference: Mapped[str | None] = mapped_column(String(80))
    digest: Mapped[str] = mapped_column(String(64))
    original: Mapped[list[dict[str, str]]] = mapped_column(JSONB)

    action: Mapped[str] = mapped_column(String(200))
    sources: Mapped[list[str]] = mapped_column(ARRAY(Text))
    destinations: Mapped[list[str]] = mapped_column(ARRAY(Text))
    fqdns: Mapped[list[str]] = mapped_column(ARRAY(Text))
    services: Mapped[list[str]] = mapped_column(ARRAY(Text))
    source_system: Mapped[str] = mapped_column(String(200))
    source_system_name: Mapped[str] = mapped_column(String(200))
    source_unknown: Mapped[bool | None]
    destination_system: Mapped[str] = mapped_column(String(200))
    destination_system_name: Mapped[str] = mapped_column(String(200))
    destination_unknown: Mapped[bool | None]
    destination_type: Mapped[str] = mapped_column(String(200))
    justification: Mapped[str] = mapped_column(Text)
    ssl_bypass: Mapped[bool | None]

    entry: Mapped[str] = mapped_column(String(10))
    missing: Mapped[list[str]] = mapped_column(ARRAY(Text))
    problems: Mapped[list[str]] = mapped_column(ARRAY(Text))
    notes: Mapped[list[str]] = mapped_column(ARRAY(Text))
    fingerprint: Mapped[str | None] = mapped_column(String(64))
    # The newest result of the validation, for lists. The report is in rule_validations.
    validation_status: Mapped[str | None] = mapped_column(String(20))
    path_status: Mapped[str | None] = mapped_column(String(20))
    validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Set when the line is no longer in ServiceNow. The rule stays, for its history.
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class TicketEvent(UuidPk, Base):
    """What happened between ServiceNow and the Hub. Only added to."""

    __tablename__ = "ticket_events"
    __table_args__ = (
        CheckConstraint("direction IN ('in', 'out', 'hub')", name="direction"),
        CheckConstraint("outcome IN ('ok', 'failed')", name="outcome"),
        Index("ix_ticket_events_ticket_at", "ticket_id", "at"),
    )

    ticket_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.clock_timestamp())
    kind: Mapped[str] = mapped_column(String(30))
    direction: Mapped[str] = mapped_column(String(5))
    outcome: Mapped[str] = mapped_column(String(10), default="ok")
    actor: Mapped[str | None] = mapped_column(String(200))
    detail: Mapped[str] = mapped_column(Text, default="", server_default="")
    changes: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default="[]")


class TicketComment(UuidPk, Base):
    """A work note on its way to ServiceNow."""

    __tablename__ = "ticket_comments"
    __table_args__ = (
        CheckConstraint("state IN ('waiting', 'sent', 'failed', 'uncertain')", name="state"),
        CheckConstraint("(state = 'sent') = (sent_at IS NOT NULL)", name="sent"),
        Index("ix_ticket_comments_ticket", "ticket_id", "created_at"),
        Index("ix_ticket_comments_state", "state"),
    )

    ticket_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tickets.id", ondelete="CASCADE"))
    author_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    body: Mapped[str] = mapped_column(Text)
    state: Mapped[str] = mapped_column(String(10), default="waiting")
    attempts: Mapped[int] = mapped_column(default=0, server_default="0")
    error: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    author: Mapped[User] = relationship(lazy="joined")
    ticket: Mapped[Ticket] = relationship(lazy="select")

    @property
    def reference(self) -> str:
        """Written with the note, so that the Hub can recognise it after a lost answer."""
        return f"NSH-{self.id.hex[:12]}"


class TicketFieldMap(Base):
    """Where each field of a ticket is found in one ServiceNow."""

    __tablename__ = "ticket_field_maps"

    integration_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("integrations.id", ondelete="CASCADE"), primary_key=True
    )
    fields: Mapped[dict[str, str]] = mapped_column(JSONB)
    # The table with the rules, and its questions. Empty: found by their titles.
    rules: Mapped[dict[str, str]] = mapped_column(JSONB, default=dict, server_default="{}")
    revision: Mapped[int] = mapped_column(default=1, server_default="1")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


@contextmanager
def open_servicenow(settings: Settings, row: Integration, purpose: str = "read") -> Iterator[ServiceNow]:
    """The only place where the integration turns into a connection. `write` is for work notes."""
    if row.type != "servicenow" or not row.base_url:
        raise ConnectorError("This integration is not a ServiceNow.")
    if row.data_origin == "simulated":
        if settings.is_production or not settings.simulator_url:
            raise ConnectorError("The simulator is not available in this installation.")
        if not row.base_url.startswith(settings.simulator_url.rstrip("/") + "/"):
            raise ConnectorError("This simulated integration does not point at the simulator.")
        account, secret = SIMULATOR
        http, sign_in = httpx.Client(timeout=30), "oauth"
    else:
        reference = row.credential(purpose)
        if reference is None or not reference.account_name:
            what = "read tickets" if purpose == "read" else "write work notes"
            raise ConnectorError(f"The integration has no account to {what}.")
        try:
            refuse_internal_address(row.base_url)
        except AddressRefused as exc:
            error = ConnectorError(str(exc))
            error.temporary = exc.temporary
            raise error from exc
        account = reference.account_name
        secret = read_secret(settings, reference.vault_name, reference.secret_name)
        http = httpx.Client(timeout=httpx.Timeout(60, connect=10), verify=tls_context(row.ca_certificate))
        sign_in = row.sign_in or "oauth"
    client = ServiceNowClient(row.base_url, account, secret, http, sign_in=sign_in)
    try:
        yield client
    finally:
        client.close()
