"""fresh MFA, emergency accounts and access by device group

Revision ID: 0005
Revises: 0004
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

APP_ROLE = "nsh_app"

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("groups", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False))
    op.add_column("user_sessions", sa.Column("method", sa.String(length=20), server_default="entra", nullable=False))
    op.add_column("user_sessions", sa.Column("mfa_at", sa.DateTime(timezone=True), nullable=True))
    op.create_table(
        "emergency_accounts",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("username", sa.String(length=50), nullable=False),
        sa.Column("password_hash", sa.String(length=300), nullable=False),
        sa.Column("totp_secret", sa.String(length=300), nullable=False),
        sa.Column("last_step", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("failed_attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_emergency_accounts_user_id_users"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("user_id", name=op.f("pk_emergency_accounts")),
        sa.UniqueConstraint("username", name=op.f("uq_emergency_accounts_username")),
    )
    op.create_table(
        "access_rules",
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("group_id", sa.String(length=100), nullable=False),
        sa.Column("all_firewalls", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_access_rules")),
        sa.UniqueConstraint("group_id", name=op.f("uq_access_rules_group_id")),
    )
    op.create_table(
        "access_rule_scopes",
        sa.Column("rule_id", sa.Uuid(), nullable=False),
        sa.Column("scope_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["rule_id"], ["access_rules.id"], name=op.f("fk_access_rule_scopes_rule_id_access_rules"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["scope_id"], ["scopes.id"], name=op.f("fk_access_rule_scopes_scope_id_scopes"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("rule_id", "scope_id", name=op.f("pk_access_rule_scopes")),
    )  # fmt: skip
    # The web application can check an emergency sign-in and count attempts. It cannot create an account,
    # change a password or replace an authenticator: that needs the owner account, on the server.
    op.execute(f"GRANT SELECT ON emergency_accounts TO {APP_ROLE}")
    op.execute(
        f"GRANT UPDATE (last_step, failed_attempts, locked_until, last_used_at) ON emergency_accounts TO {APP_ROLE}"
    )
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON access_rules, access_rule_scopes TO {APP_ROLE}")


def downgrade() -> None:
    op.drop_table("access_rule_scopes")
    op.drop_table("access_rules")
    # Without this version an emergency account would be an ordinary administrator nobody can sign in to.
    op.execute("UPDATE users SET is_active = false WHERE tenant_id = 'emergency'")
    op.drop_table("emergency_accounts")
    op.drop_column("user_sessions", "mfa_at")
    op.drop_column("user_sessions", "method")
    op.drop_column("users", "groups")
