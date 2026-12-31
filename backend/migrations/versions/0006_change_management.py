"""change management

Revision ID: 0006
Revises: 0005
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

APP_ROLE = "nsh_app"
# Requests, decisions and attempts are never deleted. History and logs can only be added to.
NO_DELETE = ("business_applications", "change_stage_settings", "change_requests", "change_stages", "change_deployments")
ADD_ONLY = ("change_events", "change_steps")

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None

# The rules that must hold even if the application has a fault.
RULES = """
CREATE FUNCTION change_stage_rules() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.status IN ('approved', 'rejected') THEN
        RAISE EXCEPTION 'a decision is final';
    END IF;
    IF NEW.decided_by_id IS NOT NULL THEN
        IF NEW.decided_by_id = (SELECT requester_id FROM change_requests WHERE id = NEW.change_id) THEN
            RAISE EXCEPTION 'the requester cannot decide on the request';
        END IF;
        IF EXISTS (SELECT 1 FROM change_stages s WHERE s.change_id = NEW.change_id AND s.round = NEW.round
                   AND s.id <> NEW.id AND s.decided_by_id = NEW.decided_by_id) THEN
            RAISE EXCEPTION 'one person cannot decide on two stages';
        END IF;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER change_stage_rules BEFORE INSERT OR UPDATE ON change_stages
    FOR EACH ROW EXECUTE FUNCTION change_stage_rules();

CREATE FUNCTION change_deployment_rules() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    request change_requests%ROWTYPE;
    needed integer;
    approved integer;
BEGIN
    IF NEW.status NOT IN ('released', 'running', 'succeeded') THEN
        RETURN NEW;
    END IF;
    SELECT * INTO request FROM change_requests WHERE id = NEW.change_id;
    IF NEW.kind <> 'rollback' THEN
        IF NEW.released_by_id = request.requester_id THEN
            RAISE EXCEPTION 'the requester cannot release the deployment';
        END IF;
        SELECT count(*), count(*) FILTER (WHERE status = 'approved') INTO needed, approved
            FROM change_stages WHERE change_id = NEW.change_id AND round = request.round AND timing = 'before';
        IF needed < 2 OR approved < needed THEN
            RAISE EXCEPTION 'the change is not approved';
        END IF;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER change_deployment_rules BEFORE INSERT OR UPDATE ON change_deployments
    FOR EACH ROW EXECUTE FUNCTION change_deployment_rules();

CREATE FUNCTION change_request_rules() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status = 'deployed' AND NOT EXISTS (SELECT 1 FROM change_deployments WHERE change_id = NEW.id
            AND kind <> 'rollback' AND status = 'succeeded' AND verified_at IS NOT NULL) THEN
        RAISE EXCEPTION 'no verified deployment';
    END IF;
    IF NEW.status = 'rolled_back' AND NOT EXISTS (SELECT 1 FROM change_deployments WHERE change_id = NEW.id
            AND kind = 'rollback' AND status = 'succeeded' AND verified_at IS NOT NULL) THEN
        RAISE EXCEPTION 'no verified rollback';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER change_request_rules BEFORE INSERT OR UPDATE ON change_requests
    FOR EACH ROW EXECUTE FUNCTION change_request_rules();
"""


def upgrade() -> None:
    op.execute("CREATE SEQUENCE change_number")
    op.create_table(
        "change_stage_settings",
        sa.Column("code", sa.String(length=30), nullable=False),
        sa.Column("name", sa.String(length=60), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default="true", nullable=False),
        sa.Column("group_id", sa.String(length=100), nullable=True),
        sa.Column("escalation_group_id", sa.String(length=100), nullable=True),
        sa.Column("due_hours", sa.Integer(), server_default="48", nullable=False),
        sa.Column("emergency_due_hours", sa.Integer(), server_default="4", nullable=False),
        sa.Column("emergency_timing", sa.String(length=10), server_default="before", nullable=False),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.CheckConstraint(
            "code IN ('application_owner', 'security', 'network', 'change_management')",
            name=op.f("ck_change_stage_settings_code"),
        ),
        sa.CheckConstraint(
            "due_hours BETWEEN 1 AND 720 AND emergency_due_hours BETWEEN 1 AND 720",
            name=op.f("ck_change_stage_settings_hours"),
        ),
        sa.PrimaryKeyConstraint("code", name=op.f("pk_change_stage_settings")),
    )
    op.create_table(
        "business_applications",
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("description", sa.String(length=500), server_default="", nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default="true", nullable=False),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"], name=op.f("fk_business_applications_owner_id_users")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_business_applications")),
    )
    op.create_index(
        "uq_business_applications_name_lower", "business_applications", [sa.literal_column("lower(name)")], unique=True
    )
    op.create_table(
        "change_requests",
        sa.Column("number", sa.Integer(), server_default=sa.text("nextval('change_number')"), nullable=False),
        sa.Column("requester_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("change_type", sa.String(length=10), nullable=False),
        sa.Column("emergency", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("priority", sa.String(length=10), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("environment", sa.String(length=20), nullable=False),
        sa.Column("sources", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("destinations", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("protocol", sa.String(length=10), nullable=True),
        sa.Column("ports", sa.String(length=200), server_default="", nullable=False),
        sa.Column("applications", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("source_zones", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("destination_zones", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("scope_id", sa.Uuid(), nullable=False),
        sa.Column("targets", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("rule_id", sa.Uuid(), nullable=True),
        sa.Column("rule_fingerprint", sa.String(length=64), nullable=True),
        sa.Column("made_rule_id", sa.Uuid(), nullable=True),
        sa.Column("business_justification", sa.Text(), nullable=False),
        sa.Column("implementation_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_on", sa.Date(), nullable=True),
        sa.Column("implementation_plan", sa.Text(), nullable=False),
        sa.Column("rollback_plan", sa.Text(), nullable=False),
        sa.Column("ticket", sa.String(length=20), nullable=True),
        sa.Column("round", sa.Integer(), server_default="0", nullable=False),
        sa.Column("validation", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("data_origin", sa.String(length=20), nullable=False),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("(change_type = 'add') = (rule_id IS NULL)", name=op.f("ck_change_requests_existing_rule")),
        sa.CheckConstraint(
            "change_type IN ('add', 'modify', 'disable', 'remove')", name=op.f("ck_change_requests_change_type")
        ),
        sa.CheckConstraint("data_origin IN ('live', 'simulated', 'demo')", name=op.f("ck_change_requests_data_origin")),
        sa.CheckConstraint(
            "priority IN ('low', 'normal', 'high', 'critical')", name=op.f("ck_change_requests_priority")
        ),
        sa.CheckConstraint(
            "protocol IS NULL OR protocol IN ('tcp', 'udp', 'icmp')", name=op.f("ck_change_requests_protocol")
        ),
        sa.CheckConstraint(
            "status IN ('draft', 'in_review', 'rejected', 'approved', 'deploying', 'deployed', 'incomplete', 'failed', 'rolling_back', 'rolled_back', 'cancelled')",
            name=op.f("ck_change_requests_status"),
        ),
        sa.ForeignKeyConstraint(
            ["application_id"],
            ["business_applications.id"],
            name=op.f("fk_change_requests_application_id_business_applications"),
        ),
        sa.ForeignKeyConstraint(
            ["made_rule_id"],
            ["policy_rules.id"],
            name=op.f("fk_change_requests_made_rule_id_policy_rules"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(["requester_id"], ["users.id"], name=op.f("fk_change_requests_requester_id_users")),
        sa.ForeignKeyConstraint(["rule_id"], ["policy_rules.id"], name=op.f("fk_change_requests_rule_id_policy_rules")),
        sa.ForeignKeyConstraint(["scope_id"], ["scopes.id"], name=op.f("fk_change_requests_scope_id_scopes")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_change_requests")),
        sa.UniqueConstraint("number", name=op.f("uq_change_requests_number")),
    )
    op.create_index("ix_change_requests_created_at_id", "change_requests", ["created_at", "id"], unique=False)
    op.create_index(op.f("ix_change_requests_requester_id"), "change_requests", ["requester_id"], unique=False)
    op.create_index(op.f("ix_change_requests_rule_id"), "change_requests", ["rule_id"], unique=False)
    op.create_index(op.f("ix_change_requests_scope_id"), "change_requests", ["scope_id"], unique=False)
    op.create_index("ix_change_requests_status", "change_requests", ["status"], unique=False)
    op.create_table(
        "change_deployments",
        sa.Column("change_id", sa.Uuid(), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=10), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("reason", sa.Text(), server_default="", nullable=False),
        sa.Column("plan", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("plan_hash", sa.String(length=64), nullable=True),
        sa.Column("checks", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
        sa.Column("prepared_by_id", sa.Uuid(), nullable=False),
        sa.Column("prepared_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("released_by_id", sa.Uuid(), nullable=True),
        sa.Column("released_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("commit_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("actual", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("comparison", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("firewalls", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
        sa.Column("snapshot", sa.LargeBinary(), nullable=True),
        sa.Column("snapshot_sha256", sa.String(length=64), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint("kind IN ('deploy', 'push', 'rollback')", name=op.f("ck_change_deployments_kind")),
        sa.CheckConstraint(
            "status <> 'succeeded' OR verified_at IS NOT NULL", name=op.f("ck_change_deployments_verified")
        ),
        sa.CheckConstraint(
            "status IN ('preparing', 'blocked', 'ready', 'released', 'running', 'succeeded', 'incomplete', 'failed', 'discarded')",
            name=op.f("ck_change_deployments_status"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('released', 'running', 'succeeded') OR released_by_id IS NOT NULL",
            name=op.f("ck_change_deployments_released"),
        ),
        sa.CheckConstraint(
            "released_by_id IS NULL OR released_by_id <> prepared_by_id", name=op.f("ck_change_deployments_two_people")
        ),
        sa.ForeignKeyConstraint(
            ["change_id"], ["change_requests.id"], name=op.f("fk_change_deployments_change_id_change_requests")
        ),
        sa.ForeignKeyConstraint(
            ["prepared_by_id"], ["users.id"], name=op.f("fk_change_deployments_prepared_by_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["released_by_id"], ["users.id"], name=op.f("fk_change_deployments_released_by_id_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_change_deployments")),
        sa.UniqueConstraint("change_id", "number", name=op.f("uq_change_deployments_change_id_number")),
    )
    op.create_index(
        "uq_change_deployments_open",
        "change_deployments",
        ["change_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('preparing', 'ready', 'released', 'running')"),
    )
    op.create_table(
        "change_events",
        sa.Column("change_id", sa.Uuid(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kind", sa.String(length=30), nullable=False),
        sa.Column("actor", sa.String(length=200), nullable=True),
        sa.Column("comment", sa.Text(), server_default="", nullable=False),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False),
        sa.Column("audit_seq", sa.Integer(), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["change_id"], ["change_requests.id"], name=op.f("fk_change_events_change_id_change_requests")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_change_events")),
    )
    op.create_index("ix_change_events_change_at", "change_events", ["change_id", "at"], unique=False)
    op.create_table(
        "change_stages",
        sa.Column("change_id", sa.Uuid(), nullable=False),
        sa.Column("round", sa.Integer(), nullable=False),
        sa.Column("code", sa.String(length=30), nullable=False),
        sa.Column("name", sa.String(length=60), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("timing", sa.String(length=10), nullable=False),
        sa.Column("approver_id", sa.Uuid(), nullable=True),
        sa.Column("group_id", sa.String(length=100), nullable=True),
        sa.Column("escalation_group_id", sa.String(length=100), nullable=True),
        sa.Column("hours", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=10), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("escalated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decided_by_id", sa.Uuid(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("comment", sa.Text(), server_default="", nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "(status IN ('approved', 'rejected')) = (decided_by_id IS NOT NULL AND decided_at IS NOT NULL)",
            name=op.f("ck_change_stages_decision"),
        ),
        sa.CheckConstraint(
            "status IN ('waiting', 'pending', 'approved', 'rejected', 'withdrawn')",
            name=op.f("ck_change_stages_status"),
        ),
        sa.CheckConstraint("timing IN ('before', 'after')", name=op.f("ck_change_stages_timing")),
        sa.ForeignKeyConstraint(["approver_id"], ["users.id"], name=op.f("fk_change_stages_approver_id_users")),
        sa.ForeignKeyConstraint(
            ["change_id"], ["change_requests.id"], name=op.f("fk_change_stages_change_id_change_requests")
        ),
        sa.ForeignKeyConstraint(["decided_by_id"], ["users.id"], name=op.f("fk_change_stages_decided_by_id_users")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_change_stages")),
        sa.UniqueConstraint("change_id", "round", "code", name=op.f("uq_change_stages_change_id_round_code")),
    )
    op.create_index("ix_change_stages_status_due_at", "change_stages", ["status", "due_at"], unique=False)
    op.create_table(
        "change_steps",
        sa.Column("deployment_id", sa.Uuid(), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("status", sa.String(length=10), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("detail", sa.Text(), server_default="", nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint("status IN ('ok', 'warning', 'failed', 'info')", name=op.f("ck_change_steps_status")),
        sa.ForeignKeyConstraint(
            ["deployment_id"], ["change_deployments.id"], name=op.f("fk_change_steps_deployment_id_change_deployments")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_change_steps")),
        sa.UniqueConstraint("deployment_id", "number", name=op.f("uq_change_steps_deployment_id_number")),
    )
    op.add_column("integration_credentials_references", sa.Column("account_name", sa.String(length=63), nullable=True))

    op.execute("ALTER SEQUENCE change_number OWNED BY change_requests.number")
    op.execute(RULES)
    op.execute(f"GRANT USAGE ON SEQUENCE change_number TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {', '.join(NO_DELETE)} TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT ON {', '.join(ADD_ONLY)} TO {APP_ROLE}")


def downgrade() -> None:
    # The older version would take the first credential it finds, and must not get this one.
    op.execute("DELETE FROM integration_credentials_references WHERE purpose = 'write'")
    op.drop_column("integration_credentials_references", "account_name")
    op.drop_table("change_steps")
    op.drop_index("ix_change_stages_status_due_at", table_name="change_stages")
    op.drop_table("change_stages")
    op.drop_index("ix_change_events_change_at", table_name="change_events")
    op.drop_table("change_events")
    op.drop_index(
        "uq_change_deployments_open",
        table_name="change_deployments",
        postgresql_where=sa.text("status IN ('preparing', 'ready', 'released', 'running')"),
    )
    op.drop_table("change_deployments")
    op.drop_index("ix_change_requests_status", table_name="change_requests")
    op.drop_index(op.f("ix_change_requests_scope_id"), table_name="change_requests")
    op.drop_index(op.f("ix_change_requests_rule_id"), table_name="change_requests")
    op.drop_index(op.f("ix_change_requests_requester_id"), table_name="change_requests")
    op.drop_index("ix_change_requests_created_at_id", table_name="change_requests")
    op.drop_table("change_requests")
    op.drop_index("uq_business_applications_name_lower", table_name="business_applications")
    op.drop_table("business_applications")
    op.drop_table("change_stage_settings")
    for name in ("change_request_rules", "change_deployment_rules", "change_stage_rules"):
        op.execute(f"DROP FUNCTION {name}()")
