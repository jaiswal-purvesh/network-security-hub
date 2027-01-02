"""network map, standards and the validation of network rules

Revision ID: 0009
Revises: 0008
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

APP_ROLE = "nsh_app"
revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "network_segments",
        sa.Column("name", sa.String(length=100, collation="C"), nullable=False),
        sa.Column("data_origin", sa.String(length=20), nullable=False),
        sa.Column("cloud", sa.String(length=20), nullable=False),
        sa.Column("account", sa.String(length=200), server_default="", nullable=False),
        sa.Column("region", sa.String(length=100), server_default="", nullable=False),
        sa.Column("environment", sa.String(length=20), nullable=True),
        sa.Column("source", sa.String(length=250), nullable=False),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("added_by_id", sa.Uuid(), nullable=True),
        sa.Column("subnets", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("routes", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("filters", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "cloud IN ('azure', 'aws', 'oci', 'gcp', 'on_premises')", name=op.f("ck_network_segments_cloud")
        ),
        sa.CheckConstraint("data_origin IN ('live', 'simulated')", name=op.f("ck_network_segments_data_origin")),
        sa.ForeignKeyConstraint(["added_by_id"], ["users.id"], name=op.f("fk_network_segments_added_by_id_users")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_network_segments")),
        sa.UniqueConstraint("data_origin", "name", name=op.f("uq_network_segments_data_origin_name")),
    )
    op.create_table(
        "network_standards",
        sa.Column("version", sa.Integer(), autoincrement=False, nullable=False),
        sa.Column("content", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("comment", sa.Text(), server_default="", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("created_by_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], name=op.f("fk_network_standards_created_by_id_users")),
        sa.PrimaryKeyConstraint("version", name=op.f("pk_network_standards")),
    )
    op.create_table(
        "firewall_networks",
        sa.Column("firewall_id", sa.Uuid(), nullable=False),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("tried_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("digest", sa.String(length=64), server_default="", nullable=False),
        sa.Column("interfaces", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
        sa.Column("routes", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
        sa.ForeignKeyConstraint(
            ["firewall_id"],
            ["firewalls.id"],
            name=op.f("fk_firewall_networks_firewall_id_firewalls"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("firewall_id", name=op.f("pk_firewall_networks")),
    )
    op.create_table(
        "rule_validations",
        sa.Column("rule_id", sa.Uuid(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("rule_digest", sa.String(length=64), nullable=False),
        sa.Column("standards_version", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("path_status", sa.String(length=20), nullable=False),
        sa.Column("results", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("paths", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "path_status IN ('complete', 'none', 'unknown')", name=op.f("ck_rule_validations_path_status")
        ),
        sa.CheckConstraint(
            "status IN ('pass', 'fail', 'warning', 'unverified')", name=op.f("ck_rule_validations_status")
        ),
        sa.ForeignKeyConstraint(
            ["rule_id"], ["ticket_rules.id"], name=op.f("fk_rule_validations_rule_id_ticket_rules"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_rule_validations")),
    )
    op.create_index("ix_rule_validations_rule_at", "rule_validations", ["rule_id", "at"], unique=False)
    op.add_column("ticket_rules", sa.Column("validation_status", sa.String(length=20), nullable=True))
    op.add_column("ticket_rules", sa.Column("path_status", sa.String(length=20), nullable=True))
    op.add_column("ticket_rules", sa.Column("validated_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("tickets", sa.Column("validation_state", sa.String(length=10), server_default="none", nullable=False))
    op.add_column("tickets", sa.Column("validation_wanted_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("tickets", sa.Column("validated_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "tickets",
        sa.Column("validation_counts", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False),
    )
    op.create_index("ix_tickets_validation_state", "tickets", ["validation_state"], unique=False)
    op.create_check_constraint(
        op.f("ck_ticket_rules_validation_status"),
        "ticket_rules",
        "validation_status IN ('pass', 'fail', 'warning', 'unverified')",
    )
    op.create_check_constraint(
        op.f("ck_ticket_rules_path_status"), "ticket_rules", "path_status IN ('complete', 'none', 'unknown')"
    )
    op.create_check_constraint(
        op.f("ck_tickets_validation_state"), "tickets", "validation_state IN ('none', 'waiting', 'done', 'failed')"
    )

    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON network_segments, firewall_networks TO {APP_ROLE}")
    # What was decided, and what was found, is never rewritten. Only the last confirmation moves.
    op.execute(f"GRANT SELECT, INSERT ON network_standards, rule_validations TO {APP_ROLE}")
    op.execute(f"GRANT UPDATE (confirmed_at, standards_version) ON rule_validations TO {APP_ROLE}")
    # Tickets that are here already are validated a minute after the update.
    op.execute(
        "UPDATE tickets SET validation_state = 'waiting', validation_wanted_at = now() "
        "WHERE first_read_at IS NOT NULL AND (status = 'details_retrieved' OR status_before_hold = 'details_retrieved')"
    )


def downgrade() -> None:
    op.execute(
        "UPDATE tickets SET status = 'details_retrieved' "
        "WHERE status IN ('pending_validation', 'validation_passed', 'validation_failed')"
    )
    op.execute(
        "UPDATE tickets SET status_before_hold = 'details_retrieved' "
        "WHERE status_before_hold IN ('pending_validation', 'validation_passed', 'validation_failed')"
    )
    op.drop_index("ix_tickets_validation_state", table_name="tickets")
    op.drop_column("tickets", "validation_counts")
    op.drop_column("tickets", "validated_at")
    op.drop_column("tickets", "validation_wanted_at")
    op.drop_column("tickets", "validation_state")
    op.drop_column("ticket_rules", "validated_at")
    op.drop_column("ticket_rules", "path_status")
    op.drop_column("ticket_rules", "validation_status")
    op.drop_index("ix_rule_validations_rule_at", table_name="rule_validations")
    op.drop_table("rule_validations")
    op.drop_table("firewall_networks")
    op.drop_table("network_standards")
    op.drop_table("network_segments")
