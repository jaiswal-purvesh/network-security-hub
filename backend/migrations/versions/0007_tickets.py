"""tickets from ServiceNow

Revision ID: 0007
Revises: 0006
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

APP_ROLE = "nsh_app"
revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

RULES = """
CREATE FUNCTION ticket_keeps_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.first_read_at IS NOT NULL THEN
        RAISE EXCEPTION 'a ticket that was read is kept';
    END IF;
    RETURN OLD;
END $$;
CREATE TRIGGER ticket_keeps_history BEFORE DELETE ON tickets
    FOR EACH ROW EXECUTE FUNCTION ticket_keeps_history();
"""


def upgrade() -> None:
    op.create_table(
        "ticket_field_maps",
        sa.Column("integration_id", sa.Uuid(), nullable=False),
        sa.Column("fields", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(
            ["integration_id"],
            ["integrations.id"],
            name=op.f("fk_ticket_field_maps_integration_id_integrations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("integration_id", name=op.f("pk_ticket_field_maps")),
    )
    op.create_table(
        "tickets",
        sa.Column("integration_id", sa.Uuid(), nullable=False),
        sa.Column("number", sa.String(length=20), nullable=False),
        sa.Column("data_origin", sa.String(length=20), nullable=False),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("status_before_hold", sa.String(length=30), nullable=True),
        sa.Column("hold_reason", sa.String(length=500), server_default="", nullable=False),
        sa.Column("added_by_id", sa.Uuid(), nullable=False),
        sa.Column("fetch_state", sa.String(length=20), nullable=False),
        sa.Column("fetch_error", sa.String(length=500), nullable=True),
        sa.Column("fetch_attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("first_read_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_read_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sys_id", sa.String(length=32), nullable=True),
        sa.Column("source_updated_at", sa.String(length=40), nullable=True),
        sa.Column("request_number", sa.String(length=40), server_default="", nullable=False),
        sa.Column("short_description", sa.String(length=500), server_default="", nullable=False),
        sa.Column("servicenow_state", sa.String(length=80), server_default="", nullable=False),
        sa.Column("requested_by", sa.String(length=200), server_default="", nullable=False),
        sa.Column("requested_by_email", sa.String(length=320), server_default="", nullable=False),
        sa.Column("assignment_group", sa.String(length=200), server_default="", nullable=False),
        sa.Column("application", sa.String(length=200), server_default="", nullable=False),
        sa.Column("business_justification", sa.Text(), server_default="", nullable=False),
        sa.Column("sources", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("source_network", sa.String(length=200), server_default="", nullable=False),
        sa.Column("destinations", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("destination_network", sa.String(length=200), server_default="", nullable=False),
        sa.Column("protocol", sa.String(length=60), server_default="", nullable=False),
        sa.Column("ports", sa.String(length=500), server_default="", nullable=False),
        sa.Column("environment", sa.String(length=20), nullable=True),
        sa.Column("start_on", sa.Date(), nullable=True),
        sa.Column("end_on", sa.Date(), nullable=True),
        sa.Column("criticality", sa.String(length=60), server_default="", nullable=False),
        sa.Column("additional_requirements", sa.Text(), server_default="", nullable=False),
        sa.Column("missing", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("problems", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("original", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("(status = 'on_hold') = (status_before_hold IS NOT NULL)", name=op.f("ck_tickets_hold")),
        sa.CheckConstraint("data_origin IN ('live', 'simulated', 'demo')", name=op.f("ck_tickets_data_origin")),
        sa.CheckConstraint(
            "fetch_state IN ('waiting', 'ok', 'not_found', 'failed')", name=op.f("ck_tickets_fetch_state")
        ),
        sa.CheckConstraint(
            "status IN ('imported', 'details_retrieved', 'pending_validation', 'validation_passed', 'validation_failed', 'pending_network_approval', 'network_approved', 'poa_generated', 'pending_poa_approval', 'poa_approved', 'scheduled', 'deployment_in_progress', 'deployment_successful', 'deployment_failed', 'rollback_in_progress', 'rolled_back', 'rejected', 'on_hold')",
            name=op.f("ck_tickets_status"),
        ),
        sa.CheckConstraint(
            "status IN ('imported', 'on_hold') OR first_read_at IS NOT NULL", name=op.f("ck_tickets_was_read")
        ),
        sa.ForeignKeyConstraint(["added_by_id"], ["users.id"], name=op.f("fk_tickets_added_by_id_users")),
        sa.ForeignKeyConstraint(
            ["integration_id"], ["integrations.id"], name=op.f("fk_tickets_integration_id_integrations")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_tickets")),
        sa.UniqueConstraint("integration_id", "number", name=op.f("uq_tickets_integration_id_number")),
    )
    op.create_index(op.f("ix_tickets_added_by_id"), "tickets", ["added_by_id"], unique=False)
    op.create_index("ix_tickets_created_at_id", "tickets", ["created_at", "id"], unique=False)
    op.create_index("ix_tickets_fetch_state", "tickets", ["integration_id", "fetch_state"], unique=False)
    op.create_index("ix_tickets_status", "tickets", ["status"], unique=False)
    op.create_table(
        "ticket_comments",
        sa.Column("ticket_id", sa.Uuid(), nullable=False),
        sa.Column("author_id", sa.Uuid(), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("state", sa.String(length=10), nullable=False),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("error", sa.String(length=500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint("(state = 'sent') = (sent_at IS NOT NULL)", name=op.f("ck_ticket_comments_sent")),
        sa.CheckConstraint(
            "state IN ('waiting', 'sent', 'failed', 'uncertain')", name=op.f("ck_ticket_comments_state")
        ),
        sa.ForeignKeyConstraint(["author_id"], ["users.id"], name=op.f("fk_ticket_comments_author_id_users")),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], name=op.f("fk_ticket_comments_ticket_id_tickets"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ticket_comments")),
    )
    op.create_index("ix_ticket_comments_state", "ticket_comments", ["state"], unique=False)
    op.create_index("ix_ticket_comments_ticket", "ticket_comments", ["ticket_id", "created_at"], unique=False)
    op.create_table(
        "ticket_events",
        sa.Column("ticket_id", sa.Uuid(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), server_default=sa.text("clock_timestamp()"), nullable=False),
        sa.Column("kind", sa.String(length=30), nullable=False),
        sa.Column("direction", sa.String(length=5), nullable=False),
        sa.Column("outcome", sa.String(length=10), nullable=False),
        sa.Column("actor", sa.String(length=200), nullable=True),
        sa.Column("detail", sa.Text(), server_default="", nullable=False),
        sa.Column("changes", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint("direction IN ('in', 'out', 'hub')", name=op.f("ck_ticket_events_direction")),
        sa.CheckConstraint("outcome IN ('ok', 'failed')", name=op.f("ck_ticket_events_outcome")),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], name=op.f("fk_ticket_events_ticket_id_tickets"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ticket_events")),
    )
    op.create_index("ix_ticket_events_ticket_at", "ticket_events", ["ticket_id", "at"], unique=False)
    op.add_column("integrations", sa.Column("sign_in", sa.String(length=10), nullable=True))
    op.create_check_constraint(
        op.f("ck_integrations_sign_in"), "integrations", "sign_in IS NULL OR sign_in IN ('oauth', 'basic')"
    )
    op.execute(RULES)
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON tickets TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON ticket_comments, ticket_field_maps TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT ON ticket_events TO {APP_ROLE}")


def downgrade() -> None:
    op.drop_constraint(op.f("ck_integrations_sign_in"), "integrations", type_="check")
    op.drop_column("integrations", "sign_in")
    op.drop_index("ix_ticket_events_ticket_at", table_name="ticket_events")
    op.drop_table("ticket_events")
    op.drop_index("ix_ticket_comments_ticket", table_name="ticket_comments")
    op.drop_index("ix_ticket_comments_state", table_name="ticket_comments")
    op.drop_table("ticket_comments")
    op.drop_index("ix_tickets_status", table_name="tickets")
    op.drop_index("ix_tickets_fetch_state", table_name="tickets")
    op.drop_index("ix_tickets_created_at_id", table_name="tickets")
    op.drop_index(op.f("ix_tickets_added_by_id"), table_name="tickets")
    op.drop_table("tickets")
    op.drop_table("ticket_field_maps")
    op.execute("DROP FUNCTION ticket_keeps_history()")
    # The older version does not know this type and could not show the list of integrations.
    op.execute("DELETE FROM integrations WHERE type = 'servicenow'")
