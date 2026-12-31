"""Imports every table, so Alembic and the worker see the full schema."""

from app.modules.assessment.infrastructure import (
    AssessmentRun,
    CheckSetting,
    Finding,
    FindingEvent,
    RuleUsageState,
)
from app.modules.audit.infrastructure import AuditLog
from app.modules.firewalls.infrastructure import Firewall, FirewallScope, HealthSample, Scope
from app.modules.identity.infrastructure import Permission, Role, RolePermission, User, UserRole, UserSession
from app.modules.integrations.infrastructure import CredentialReference, Integration
from app.modules.jobs.infrastructure import SyncJob
from app.modules.notifications.infrastructure import Notification
from app.modules.policies.infrastructure import (
    PolicyObject,
    PolicyRule,
    PolicySnapshot,
    PolicyTemplate,
    RuleEvent,
    RuleUsageDay,
)
from app.modules.settings.infrastructure import SystemSetting

__all__ = [
    "AssessmentRun",
    "AuditLog",
    "CheckSetting",
    "CredentialReference",
    "Finding",
    "FindingEvent",
    "Firewall",
    "FirewallScope",
    "HealthSample",
    "Integration",
    "Notification",
    "Permission",
    "PolicyObject",
    "PolicyRule",
    "PolicySnapshot",
    "PolicyTemplate",
    "Role",
    "RolePermission",
    "RuleEvent",
    "RuleUsageDay",
    "RuleUsageState",
    "Scope",
    "SyncJob",
    "SystemSetting",
    "User",
    "UserRole",
    "UserSession",
]  # fmt: skip
