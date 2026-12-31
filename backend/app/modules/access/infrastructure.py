import uuid

from sqlalchemy import ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base, Timestamps, UuidPk
from app.modules.firewalls.infrastructure import Scope


class AccessRule(UuidPk, Timestamps, Base):
    """Members of an Entra group see these device groups, with everything below them."""

    __tablename__ = "access_rules"

    name: Mapped[str] = mapped_column(String(100))
    group_id: Mapped[str] = mapped_column(String(100), unique=True)  # lower case
    all_firewalls: Mapped[bool] = mapped_column(default=False, server_default="false")
    revision: Mapped[int] = mapped_column(default=1, server_default="1")

    scopes: Mapped[list[Scope]] = relationship(secondary="access_rule_scopes", lazy="selectin")


class AccessRuleScope(Base):
    __tablename__ = "access_rule_scopes"

    rule_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("access_rules.id", ondelete="CASCADE"), primary_key=True)
    scope_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scopes.id", ondelete="CASCADE"), primary_key=True)
