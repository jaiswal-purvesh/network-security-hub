import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base, Timestamps, UuidPk
from app.modules.firewalls.infrastructure import Firewall
from app.modules.identity.infrastructure import User
from app.modules.network.domain import CLOUDS


class NetworkSegment(UuidPk, Timestamps, Base):
    """A VNet, a VPC, a transit gateway or a site network, with everything that decides about its traffic.

    Subnets, routes and filters are read and replaced as a whole, so they live in the record.
    """

    __tablename__ = "network_segments"
    __table_args__ = (
        UniqueConstraint("data_origin", "name"),
        CheckConstraint("data_origin IN ('live', 'simulated')", name="data_origin"),
        CheckConstraint(f"cloud IN ({', '.join(repr(c) for c in CLOUDS)})", name="cloud"),
    )

    name: Mapped[str] = mapped_column(String(100, collation="C"))
    data_origin: Mapped[str] = mapped_column(String(20))
    cloud: Mapped[str] = mapped_column(String(20))
    account: Mapped[str] = mapped_column(String(200), default="", server_default="")
    region: Mapped[str] = mapped_column(String(100), default="", server_default="")
    environment: Mapped[str | None] = mapped_column(String(20))
    source: Mapped[str] = mapped_column(String(250))  # where it was read from, for people
    read_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    added_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    subnets: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)
    routes: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)
    filters: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)

    added_by: Mapped[User | None] = relationship(lazy="joined")


class FirewallNetwork(Base):
    """Interfaces and active routes of one firewall, as last read."""

    __tablename__ = "firewall_networks"

    firewall_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("firewalls.id", ondelete="CASCADE"), primary_key=True)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # the last time it worked
    tried_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    error: Mapped[str | None] = mapped_column(Text)
    digest: Mapped[str] = mapped_column(String(64), default="", server_default="")
    interfaces: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default="[]")
    routes: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default="[]")

    firewall: Mapped[Firewall] = relationship(lazy="joined")
