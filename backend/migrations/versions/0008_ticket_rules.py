"""network rules inside a ticket

Revision ID: 0008
Revises: 0007
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

APP_ROLE = "nsh_app"
revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ticket_rules",
        sa.Column("ticket_id", sa.Uuid(), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("origin", sa.String(length=10), nullable=False),
        sa.Column("row_reference", sa.String(length=80), nullable=True),
        sa.Column("digest", sa.String(length=64), nullable=False),
        sa.Column("original", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("action", sa.String(length=200), nullable=False),
        sa.Column("sources", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("destinations", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("fqdns", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("services", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("source_system", sa.String(length=200), nullable=False),
        sa.Column("source_system_name", sa.String(length=200), nullable=False),
        sa.Column("source_unknown", sa.Boolean(), nullable=True),
        sa.Column("destination_system", sa.String(length=200), nullable=False),
        sa.Column("destination_system_name", sa.String(length=200), nullable=False),
        sa.Column("destination_unknown", sa.Boolean(), nullable=True),
        sa.Column("destination_type", sa.String(length=200), nullable=False),
        sa.Column("justification", sa.Text(), nullable=False),
        sa.Column("ssl_bypass", sa.Boolean(), nullable=True),
        sa.Column("entry", sa.String(length=10), nullable=False),
        sa.Column("missing", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("problems", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("notes", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=True),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("entry IN ('complete', 'incomplete', 'invalid')", name=op.f("ck_ticket_rules_entry")),
        sa.CheckConstraint("origin IN ('table', 'ticket')", name=op.f("ck_ticket_rules_origin")),
        sa.CheckConstraint("number > 0", name=op.f("ck_ticket_rules_number")),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], name=op.f("fk_ticket_rules_ticket_id_tickets"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ticket_rules")),
        sa.UniqueConstraint("ticket_id", "number", name=op.f("uq_ticket_rules_ticket_id_number")),
    )
    op.create_index("ix_ticket_rules_fingerprint", "ticket_rules", ["fingerprint"], unique=False)
    op.add_column(
        "ticket_field_maps",
        sa.Column("rules", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False),
    )
    op.add_column("tickets", sa.Column("rule_count", sa.Integer(), server_default="0", nullable=False))
    op.add_column("tickets", sa.Column("rule_trouble", sa.Integer(), server_default="0", nullable=False))

    op.execute(f"GRANT SELECT, INSERT, UPDATE ON ticket_rules TO {APP_ROLE}")
    # Tickets that are here already get their rules at the next reading, a minute after the update.
    op.execute(
        "UPDATE tickets SET fetch_state = 'waiting', fetch_attempts = 0 "
        "WHERE first_read_at IS NOT NULL AND status NOT IN ('deployment_successful', 'rolled_back', 'rejected')"
    )


def downgrade() -> None:
    op.drop_column("tickets", "rule_trouble")
    op.drop_column("tickets", "rule_count")
    op.drop_column("ticket_field_maps", "rules")
    op.drop_index("ix_ticket_rules_fingerprint", table_name="ticket_rules")
    op.drop_table("ticket_rules")
