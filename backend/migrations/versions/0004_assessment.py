"""assessment

Revision ID: 0004
Revises: 0003
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

APP_ROLE = "nsh_app"
# No DELETE on findings, and history can only be added to.
NO_DELETE = ("findings", "assessment_checks")
ADD_ONLY = ("finding_events", "assessment_runs")
READ_WRITE = ("policy_rule_usage", "rule_usage_states")

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE SEQUENCE finding_number")
    op.create_table(
        "assessment_checks",
        sa.Column("code", sa.String(length=50), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("severity", sa.String(length=10), nullable=False),
        sa.Column("params", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')", name=op.f("ck_assessment_checks_severity")
        ),
        sa.PrimaryKeyConstraint("code", name=op.f("pk_assessment_checks")),
    )
    op.create_table(
        "assessment_runs",
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("metrics", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_assessment_runs")),
    )
    op.create_index(op.f("ix_assessment_runs_started_at"), "assessment_runs", ["started_at"], unique=False)
    op.create_table(
        "findings",
        sa.Column("number", sa.Integer(), server_default=sa.text("nextval('finding_number')"), nullable=False),
        sa.Column("rule_id", sa.Uuid(), nullable=False),
        sa.Column("check_code", sa.String(length=50), nullable=False),
        sa.Column("severity", sa.String(length=10), nullable=False),
        sa.Column("sort_key", sa.String(length=30, collation="C"), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evidence", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("rule_digest", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("detected", sa.Boolean(), nullable=False),
        sa.Column("first_detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("occurrences", sa.Integer(), nullable=False),
        sa.Column("assignee_id", sa.Uuid(), nullable=True),
        sa.Column("ticket", sa.String(length=100), nullable=True),
        sa.Column("due_on", sa.Date(), nullable=True),
        sa.Column("exception_reason", sa.Text(), nullable=True),
        sa.Column("exception_until", sa.Date(), nullable=True),
        sa.Column("exception_requested_by", sa.Uuid(), nullable=True),
        sa.Column("exception_approved_by", sa.Uuid(), nullable=True),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')", name=op.f("ck_findings_severity")
        ),
        sa.CheckConstraint(
            "status <> 'accepted' OR exception_until IS NOT NULL", name=op.f("ck_findings_exception_has_an_end")
        ),
        sa.CheckConstraint(
            "status IN ('open', 'under_review', 'remediation_requested', 'exception_requested', 'accepted', 'fixed', 'closed')",
            name=op.f("ck_findings_status"),
        ),
        sa.ForeignKeyConstraint(
            ["assignee_id"], ["users.id"], name=op.f("fk_findings_assignee_id_users"), ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["exception_approved_by"],
            ["users.id"],
            name=op.f("fk_findings_exception_approved_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["exception_requested_by"],
            ["users.id"],
            name=op.f("fk_findings_exception_requested_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["rule_id"], ["policy_rules.id"], name=op.f("fk_findings_rule_id_policy_rules"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_findings")),
        sa.UniqueConstraint("rule_id", "check_code", name=op.f("uq_findings_rule_id_check_code")),
    )
    op.create_index(op.f("ix_findings_assignee_id"), "findings", ["assignee_id"], unique=False)
    op.create_index(op.f("ix_findings_check_code"), "findings", ["check_code"], unique=False)
    op.create_index("ix_findings_sort_key_id", "findings", ["sort_key", "id"], unique=False)
    op.create_index(op.f("ix_findings_status"), "findings", ["status"], unique=False)
    op.create_table(
        "policy_rule_usage",
        sa.Column("rule_id", sa.Uuid(), nullable=False),
        sa.Column("day", sa.Date(), nullable=False),
        sa.Column("gained", sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(
            ["rule_id"], ["policy_rules.id"], name=op.f("fk_policy_rule_usage_rule_id_policy_rules"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("rule_id", "day", name=op.f("pk_policy_rule_usage")),
    )
    op.create_index(op.f("ix_policy_rule_usage_day"), "policy_rule_usage", ["day"], unique=False)
    op.create_table(
        "rule_usage_states",
        sa.Column("rule_id", sa.Uuid(), nullable=False),
        sa.Column("state", sa.String(length=20), nullable=False),
        sa.Column("last_hit_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("idle_since", sa.DateTime(timezone=True), nullable=True),
        sa.Column("counting_since", sa.DateTime(timezone=True), nullable=True),
        sa.Column("complete", sa.Boolean(), nullable=False),
        sa.Column("missing", sa.ARRAY(sa.Text()), nullable=False),
        sa.Column("logs_traffic", sa.Boolean(), nullable=False),
        sa.Column("assessed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["rule_id"], ["policy_rules.id"], name=op.f("fk_rule_usage_states_rule_id_policy_rules"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("rule_id", name=op.f("pk_rule_usage_states")),
    )
    op.create_table(
        "finding_events",
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kind", sa.String(length=30), nullable=False),
        sa.Column("actor", sa.String(length=200), nullable=True),
        sa.Column("comment", sa.Text(), server_default="", nullable=False),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["finding_id"], ["findings.id"], name=op.f("fk_finding_events_finding_id_findings"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_finding_events")),
    )
    op.create_index("ix_finding_events_finding_at", "finding_events", ["finding_id", "at"], unique=False)
    op.add_column("policy_rules", sa.Column("business_justification", sa.Text(), nullable=True))
    op.execute("ALTER SEQUENCE finding_number OWNED BY findings.number")
    op.execute(f"GRANT USAGE ON SEQUENCE finding_number TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {', '.join(NO_DELETE)} TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT ON {', '.join(ADD_ONLY)} TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {', '.join(READ_WRITE)} TO {APP_ROLE}")


def downgrade() -> None:
    op.drop_column("policy_rules", "business_justification")
    op.drop_index("ix_finding_events_finding_at", table_name="finding_events")
    op.drop_table("finding_events")
    op.drop_table("rule_usage_states")
    op.drop_index(op.f("ix_policy_rule_usage_day"), table_name="policy_rule_usage")
    op.drop_table("policy_rule_usage")
    op.drop_index(op.f("ix_findings_status"), table_name="findings")
    op.drop_index("ix_findings_sort_key_id", table_name="findings")
    op.drop_index(op.f("ix_findings_check_code"), table_name="findings")
    op.drop_index(op.f("ix_findings_assignee_id"), table_name="findings")
    op.drop_table("findings")
    op.drop_index(op.f("ix_assessment_runs_started_at"), table_name="assessment_runs")
    op.drop_table("assessment_runs")
    op.drop_table("assessment_checks")
