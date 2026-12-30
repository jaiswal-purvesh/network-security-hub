"""rules

Revision ID: 0003
Revises: 0002
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

APP_ROLE = "nsh_app"
# No DELETE: a rule or object that disappears is marked as removed and keeps its history.
NO_DELETE = ("policy_rules", "policy_objects", "policy_templates")
# No UPDATE: history is written once, and only the nightly clean-up deletes it.
WRITE_ONCE = ("policy_rule_events", "policy_snapshots")
CHECKS = (
    (
        "firewalls",
        "data_origin",
        "data_origin IN ('live', 'simulated', 'demo', 'manual')",
        "data_origin IN ('live', 'simulated', 'demo')",
    ),
    ("firewalls", "manual_without_integration", "(integration_id IS NULL) = (data_origin = 'manual')", None),
    ("firewalls", "environment", "environment IN ('production', 'dr', 'uat', 'test', 'development', 'lab')", None),
    ("scopes", "kind", "kind IN ('shared', 'device_group', 'vsys')", "kind IN ('device_group', 'vsys')"),
    ("sync_jobs", "trigger", "trigger IN ('manual', 'schedule', 'retry')", "trigger IN ('manual', 'schedule')"),
    (
        "integrations",
        "sync_interval_minutes",
        "sync_interval_minutes = 0 OR sync_interval_minutes BETWEEN 15 AND 1440",
        None,
    ),
)

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE SEQUENCE firewall_number")
    op.create_table(
        "policy_snapshots",
        sa.Column("integration_id", sa.Uuid(), nullable=False),
        sa.Column("taken_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("rules", sa.Integer(), nullable=False),
        sa.Column("objects", sa.Integer(), nullable=False),
        sa.Column("content", sa.LargeBinary(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["integration_id"],
            ["integrations.id"],
            name=op.f("fk_policy_snapshots_integration_id_integrations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policy_snapshots")),
    )
    op.create_index(
        "ix_policy_snapshots_integration_taken", "policy_snapshots", ["integration_id", "taken_at"], unique=False
    )
    op.create_table(
        "policy_templates",
        sa.Column("integration_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=20), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("members", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("firewalls", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("data_origin", sa.String(length=20), nullable=False),
        sa.Column("provider_attributes", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "data_origin IN ('live', 'simulated', 'demo')", name=op.f("ck_policy_templates_data_origin")
        ),
        sa.CheckConstraint("kind IN ('template', 'template_stack')", name=op.f("ck_policy_templates_kind")),
        sa.ForeignKeyConstraint(
            ["integration_id"],
            ["integrations.id"],
            name=op.f("fk_policy_templates_integration_id_integrations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policy_templates")),
        sa.UniqueConstraint(
            "integration_id", "kind", "name", name=op.f("uq_policy_templates_integration_id_kind_name")
        ),
    )
    op.create_table(
        "policy_objects",
        sa.Column("integration_id", sa.Uuid(), nullable=False),
        sa.Column("scope_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=20), nullable=False),
        sa.Column("name", sa.String(length=255, collation="C"), nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("value_type", sa.String(length=20), nullable=False),
        sa.Column("members", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("tags", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("data_origin", sa.String(length=20), nullable=False),
        sa.Column("provider_attributes", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("data_origin IN ('live', 'simulated', 'demo')", name=op.f("ck_policy_objects_data_origin")),
        sa.CheckConstraint(
            "kind IN ('address', 'address_group', 'service', 'service_group')", name=op.f("ck_policy_objects_kind")
        ),
        sa.ForeignKeyConstraint(
            ["integration_id"],
            ["integrations.id"],
            name=op.f("fk_policy_objects_integration_id_integrations"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["scope_id"], ["scopes.id"], name=op.f("fk_policy_objects_scope_id_scopes"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policy_objects")),
        sa.UniqueConstraint("scope_id", "kind", "name", name=op.f("uq_policy_objects_scope_id_kind_name")),
    )
    op.create_index(op.f("ix_policy_objects_integration_id"), "policy_objects", ["integration_id"], unique=False)
    op.create_index("ix_policy_objects_name_id", "policy_objects", ["name", "id"], unique=False)
    op.create_table(
        "policy_rules",
        sa.Column("integration_id", sa.Uuid(), nullable=False),
        sa.Column("scope_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=10), nullable=False),
        sa.Column("rulebase", sa.String(length=10), nullable=False),
        sa.Column("external_id", sa.String(length=300), nullable=False),
        sa.Column("uuid", sa.String(length=40), nullable=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("sort_key", sa.Text(collation="C"), nullable=False),
        sa.Column("rule_type", sa.String(length=30), nullable=False),
        sa.Column("source_zones", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("sources", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("destination_zones", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("destinations", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("applications", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("services", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("action", sa.String(length=30), nullable=True),
        sa.Column("security_profile", sa.Text(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("tags", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("negate_source", sa.Boolean(), nullable=False),
        sa.Column("negate_destination", sa.Boolean(), nullable=False),
        sa.Column("targets", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("target_negate", sa.Boolean(), nullable=False),
        sa.Column("translated_sources", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("translated_destinations", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("translated_port", sa.String(length=50), nullable=True),
        sa.Column("ranges_digest", sa.String(length=64), nullable=False),
        sa.Column("source_ranges", postgresql.NUMMULTIRANGE(), nullable=False),
        sa.Column("destination_ranges", postgresql.NUMMULTIRANGE(), nullable=False),
        sa.Column("port_ranges", postgresql.INT4MULTIRANGE(), nullable=False),
        sa.Column("unresolved_addresses", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("unresolved_services", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("hit_count", sa.BigInteger(), nullable=True),
        sa.Column("last_hit_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("hits", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False),
        sa.Column("owner", sa.String(length=200), nullable=True),
        sa.Column("application_name", sa.String(length=200), nullable=True),
        sa.Column("expires_on", sa.Date(), nullable=True),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("data_origin", sa.String(length=20), nullable=False),
        sa.Column("provider_attributes", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("data_origin IN ('live', 'simulated', 'demo')", name=op.f("ck_policy_rules_data_origin")),
        sa.CheckConstraint("kind IN ('security', 'nat')", name=op.f("ck_policy_rules_kind")),
        sa.CheckConstraint("rulebase IN ('pre', 'local', 'post')", name=op.f("ck_policy_rules_rulebase")),
        sa.ForeignKeyConstraint(
            ["integration_id"],
            ["integrations.id"],
            name=op.f("fk_policy_rules_integration_id_integrations"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["scope_id"], ["scopes.id"], name=op.f("fk_policy_rules_scope_id_scopes"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policy_rules")),
        sa.UniqueConstraint(
            "scope_id",
            "kind",
            "rulebase",
            "external_id",
            name=op.f("uq_policy_rules_scope_id_kind_rulebase_external_id"),
        ),
    )
    op.create_index(
        "ix_policy_rules_destination_ranges",
        "policy_rules",
        ["destination_ranges"],
        unique=False,
        postgresql_using="gist",
    )
    op.create_index(op.f("ix_policy_rules_expires_on"), "policy_rules", ["expires_on"], unique=False)
    op.create_index(op.f("ix_policy_rules_integration_id"), "policy_rules", ["integration_id"], unique=False)
    op.create_index(op.f("ix_policy_rules_name"), "policy_rules", ["name"], unique=False)
    op.create_index(
        "ix_policy_rules_port_ranges", "policy_rules", ["port_ranges"], unique=False, postgresql_using="gist"
    )
    op.create_index("ix_policy_rules_sort_key_id", "policy_rules", ["sort_key", "id"], unique=False)
    op.create_index(
        "ix_policy_rules_source_ranges", "policy_rules", ["source_ranges"], unique=False, postgresql_using="gist"
    )
    op.create_table(
        "policy_rule_events",
        sa.Column("rule_id", sa.Uuid(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kind", sa.String(length=10), nullable=False),
        sa.Column("changes", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False),
        sa.Column("actor", sa.String(length=200), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "kind IN ('added', 'changed', 'removed', 'returned', 'details')", name=op.f("ck_policy_rule_events_kind")
        ),
        sa.ForeignKeyConstraint(
            ["rule_id"],
            ["policy_rules.id"],
            name=op.f("fk_policy_rule_events_rule_id_policy_rules"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policy_rule_events")),
    )
    op.create_index(op.f("ix_policy_rule_events_at"), "policy_rule_events", ["at"], unique=False)
    op.create_index("ix_policy_rule_events_rule_at", "policy_rule_events", ["rule_id", "at"], unique=False)
    op.add_column(
        "firewalls",
        sa.Column("number", sa.Integer(), server_default=sa.text("nextval('firewall_number')"), nullable=False),
    )
    op.add_column(
        "firewalls", sa.Column("vendor", sa.String(length=100), server_default="Palo Alto Networks", nullable=False)
    )
    op.add_column("firewalls", sa.Column("location", sa.String(length=100), nullable=True))
    op.add_column("firewalls", sa.Column("environment", sa.String(length=20), nullable=True))
    op.add_column("firewalls", sa.Column("owner", sa.String(length=200), nullable=True))
    op.add_column("firewalls", sa.Column("notes", sa.Text(), server_default="", nullable=False))
    op.add_column("firewalls", sa.Column("revision", sa.Integer(), server_default="1", nullable=False))
    op.alter_column("firewalls", "integration_id", existing_type=sa.UUID(), nullable=True)
    op.alter_column("firewalls", "external_id", existing_type=sa.VARCHAR(length=100), nullable=True)
    op.alter_column("firewalls", "connected", existing_type=sa.BOOLEAN(), nullable=True)
    op.create_index(op.f("ix_firewalls_environment"), "firewalls", ["environment"], unique=False)
    op.create_index(op.f("ix_firewalls_location"), "firewalls", ["location"], unique=False)
    op.create_index(
        "uq_firewalls_manual_external_id",
        "firewalls",
        ["external_id"],
        unique=True,
        postgresql_where=sa.text("integration_id IS NULL"),
    )
    op.add_column("integrations", sa.Column("sync_interval_minutes", sa.Integer(), server_default="60", nullable=False))
    op.add_column("integrations", sa.Column("next_sync_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("sync_jobs", sa.Column("attempt", sa.Integer(), server_default="1", nullable=False))
    op.add_column("sync_jobs", sa.Column("retryable", sa.Boolean(), server_default="false", nullable=False))
    op.create_index(
        "ix_sync_jobs_integration_created", "sync_jobs", ["integration_id", "job_type", "created_at"], unique=False
    )

    for table, name, new, old in CHECKS:
        if old:
            op.drop_constraint(op.f(f"ck_{table}_{name}"), table)
        op.create_check_constraint(op.f(f"ck_{table}_{name}"), table, new)
    op.execute("ALTER SEQUENCE firewall_number OWNED BY firewalls.number")
    op.execute(f"GRANT USAGE ON SEQUENCE firewall_number TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {', '.join(NO_DELETE)} TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT, DELETE ON {', '.join(WRITE_ONCE)} TO {APP_ROLE}")


def downgrade() -> None:
    # What the older version cannot hold goes: firewalls added by hand, the Shared scope and marks of a retry.
    op.execute("DELETE FROM firewalls WHERE integration_id IS NULL")
    op.execute("DELETE FROM scopes WHERE kind = 'shared'")
    op.execute("UPDATE sync_jobs SET trigger = 'schedule' WHERE trigger = 'retry'")
    for table, name, _, old in CHECKS:
        op.drop_constraint(op.f(f"ck_{table}_{name}"), table)
        if old:
            op.create_check_constraint(op.f(f"ck_{table}_{name}"), table, old)
    op.drop_index("ix_sync_jobs_integration_created", table_name="sync_jobs")
    op.drop_column("sync_jobs", "retryable")
    op.drop_column("sync_jobs", "attempt")
    op.drop_column("integrations", "next_sync_at")
    op.drop_column("integrations", "sync_interval_minutes")
    op.drop_index(
        "uq_firewalls_manual_external_id", table_name="firewalls", postgresql_where=sa.text("integration_id IS NULL")
    )
    op.drop_index(op.f("ix_firewalls_location"), table_name="firewalls")
    op.drop_index(op.f("ix_firewalls_environment"), table_name="firewalls")
    op.alter_column("firewalls", "connected", existing_type=sa.BOOLEAN(), nullable=False)
    op.alter_column("firewalls", "external_id", existing_type=sa.VARCHAR(length=100), nullable=False)
    op.alter_column("firewalls", "integration_id", existing_type=sa.UUID(), nullable=False)
    op.drop_column("firewalls", "revision")
    op.drop_column("firewalls", "notes")
    op.drop_column("firewalls", "owner")
    op.drop_column("firewalls", "environment")
    op.drop_column("firewalls", "location")
    op.drop_column("firewalls", "vendor")
    op.drop_column("firewalls", "number")
    op.drop_index("ix_policy_rule_events_rule_at", table_name="policy_rule_events")
    op.drop_index(op.f("ix_policy_rule_events_at"), table_name="policy_rule_events")
    op.drop_table("policy_rule_events")
    op.drop_index("ix_policy_rules_source_ranges", table_name="policy_rules", postgresql_using="gist")
    op.drop_index("ix_policy_rules_sort_key_id", table_name="policy_rules")
    op.drop_index("ix_policy_rules_port_ranges", table_name="policy_rules", postgresql_using="gist")
    op.drop_index(op.f("ix_policy_rules_name"), table_name="policy_rules")
    op.drop_index(op.f("ix_policy_rules_integration_id"), table_name="policy_rules")
    op.drop_index(op.f("ix_policy_rules_expires_on"), table_name="policy_rules")
    op.drop_index("ix_policy_rules_destination_ranges", table_name="policy_rules", postgresql_using="gist")
    op.drop_table("policy_rules")
    op.drop_index("ix_policy_objects_name_id", table_name="policy_objects")
    op.drop_index(op.f("ix_policy_objects_integration_id"), table_name="policy_objects")
    op.drop_table("policy_objects")
    op.drop_table("policy_templates")
    op.drop_index("ix_policy_snapshots_integration_taken", table_name="policy_snapshots")
    op.drop_table("policy_snapshots")
