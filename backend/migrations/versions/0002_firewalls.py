"""firewalls

Revision ID: 0002
Revises: 0001
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

APP_ROLE = "nsh_app"
# No DELETE on firewalls and scopes: an item that disappears is marked as removed and keeps its history.
NO_DELETE = ("firewalls", "scopes")
READ_WRITE = ("firewall_scopes", "health_samples")

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "firewalls",
        sa.Column("integration_id", sa.Uuid(), nullable=False),
        sa.Column("external_id", sa.String(length=100), nullable=False),
        sa.Column("hostname", sa.String(length=255, collation="C"), nullable=False),
        sa.Column("management_ip", sa.String(length=45), nullable=True),
        sa.Column("model", sa.String(length=100), nullable=False),
        sa.Column("version", sa.String(length=50), nullable=False),
        sa.Column("connected", sa.Boolean(), nullable=False),
        sa.Column("ha_state", sa.String(length=50), nullable=True),
        sa.Column("ha_peer_external_id", sa.String(length=100), nullable=True),
        sa.Column("policy_status", sa.String(length=20), nullable=False),
        sa.Column("health", sa.String(length=20), server_default="unknown", nullable=False),
        sa.Column("health_reasons", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
        sa.Column("health_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("data_origin", sa.String(length=20), nullable=False),
        sa.Column("provider_attributes", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("data_origin IN ('live', 'simulated', 'demo')", name=op.f("ck_firewalls_data_origin")),
        sa.CheckConstraint("health IN ('good', 'warning', 'critical', 'unknown')", name=op.f("ck_firewalls_health")),
        sa.CheckConstraint(
            "policy_status IN ('in_sync', 'out_of_sync', 'unknown')", name=op.f("ck_firewalls_policy_status")
        ),
        sa.ForeignKeyConstraint(
            ["integration_id"],
            ["integrations.id"],
            name=op.f("fk_firewalls_integration_id_integrations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_firewalls")),
        sa.UniqueConstraint("integration_id", "external_id", name=op.f("uq_firewalls_integration_id_external_id")),
    )
    op.create_index("ix_firewalls_hostname_id", "firewalls", ["hostname", "id"], unique=False)
    op.create_table(
        "scopes",
        sa.Column("integration_id", sa.Uuid(), nullable=False),
        sa.Column("external_id", sa.String(length=255), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("kind", sa.String(length=20), nullable=False),
        sa.Column("parent_id", sa.Uuid(), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("data_origin", sa.String(length=20), nullable=False),
        sa.Column("provider_attributes", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("data_origin IN ('live', 'simulated', 'demo')", name=op.f("ck_scopes_data_origin")),
        sa.CheckConstraint("kind IN ('device_group', 'vsys')", name=op.f("ck_scopes_kind")),
        sa.ForeignKeyConstraint(
            ["integration_id"],
            ["integrations.id"],
            name=op.f("fk_scopes_integration_id_integrations"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["parent_id"], ["scopes.id"], name=op.f("fk_scopes_parent_id_scopes"), ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scopes")),
        sa.UniqueConstraint("integration_id", "external_id", name=op.f("uq_scopes_integration_id_external_id")),
    )
    op.create_index(op.f("ix_scopes_parent_id"), "scopes", ["parent_id"], unique=False)
    op.create_table(
        "firewall_scopes",
        sa.Column("firewall_id", sa.Uuid(), nullable=False),
        sa.Column("scope_id", sa.Uuid(), nullable=False),
        sa.Column("vsys", sa.String(length=50), nullable=False),
        sa.Column("policy_status", sa.String(length=20), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["firewall_id"], ["firewalls.id"], name=op.f("fk_firewall_scopes_firewall_id_firewalls"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["scope_id"], ["scopes.id"], name=op.f("fk_firewall_scopes_scope_id_scopes"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_firewall_scopes")),
        sa.UniqueConstraint(
            "firewall_id", "scope_id", "vsys", name=op.f("uq_firewall_scopes_firewall_id_scope_id_vsys")
        ),
    )
    op.create_index(op.f("ix_firewall_scopes_scope_id"), "firewall_scopes", ["scope_id"], unique=False)
    op.create_table(
        "health_samples",
        sa.Column("firewall_id", sa.Uuid(), nullable=False),
        sa.Column("taken_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("management_cpu", sa.Float(), nullable=True),
        sa.Column("dataplane_cpu", sa.Float(), nullable=True),
        sa.Column("disk_used", sa.Float(), nullable=True),
        sa.Column("session_use", sa.Float(), nullable=True),
        sa.Column("sessions", sa.Integer(), nullable=True),
        sa.Column("sessions_max", sa.Integer(), nullable=True),
        sa.Column("new_sessions_per_second", sa.Integer(), nullable=True),
        sa.Column("throughput_kbps", sa.Integer(), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["firewall_id"], ["firewalls.id"], name=op.f("fk_health_samples_firewall_id_firewalls"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_health_samples")),
    )
    op.create_index("ix_health_samples_firewall_taken", "health_samples", ["firewall_id", "taken_at"], unique=False)
    op.create_index(op.f("ix_health_samples_taken_at"), "health_samples", ["taken_at"], unique=False)
    op.add_column("integrations", sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("integrations", sa.Column("ca_certificate", sa.Text(), nullable=True))

    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {', '.join(NO_DELETE)} TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {', '.join(READ_WRITE)} TO {APP_ROLE}")


def downgrade() -> None:
    op.drop_column("integrations", "ca_certificate")
    op.drop_column("integrations", "last_synced_at")
    op.drop_index(op.f("ix_health_samples_taken_at"), table_name="health_samples")
    op.drop_index("ix_health_samples_firewall_taken", table_name="health_samples")
    op.drop_table("health_samples")
    op.drop_index(op.f("ix_firewall_scopes_scope_id"), table_name="firewall_scopes")
    op.drop_table("firewall_scopes")
    op.drop_index(op.f("ix_scopes_parent_id"), table_name="scopes")
    op.drop_table("scopes")
    op.drop_index("ix_firewalls_hostname_id", table_name="firewalls")
    op.drop_table("firewalls")
