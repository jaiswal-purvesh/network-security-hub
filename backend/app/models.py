"""Imports every table, so Alembic and the worker see the full schema."""

from app.modules.access.infrastructure import AccessRule, AccessRuleScope
from app.modules.assessment.infrastructure import (
    AssessmentRun,
    CheckSetting,
    Finding,
    FindingEvent,
    RuleUsageState,
)
from app.modules.audit.infrastructure import AuditLog
from app.modules.changes.infrastructure import (
    BusinessApplication,
    ChangeDeployment,
    ChangeEvent,
    ChangeRequest,
    ChangeStage,
    ChangeStep,
    StageSetting,
)
from app.modules.firewalls.infrastructure import Firewall, FirewallScope, HealthSample, Scope
from app.modules.identity.infrastructure import (
    EmergencyAccount,
    Permission,
    Role,
    RolePermission,
    User,
    UserRole,
    UserSession,
)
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
from app.modules.tickets.infrastructure import Ticket, TicketComment, TicketEvent, TicketFieldMap, TicketRule

__all__ = [
    "AccessRule",
    "AccessRuleScope",
    "AssessmentRun",
    "AuditLog",
    "BusinessApplication",
    "ChangeDeployment",
    "ChangeEvent",
    "ChangeRequest",
    "ChangeStage",
    "ChangeStep",
    "CheckSetting",
    "CredentialReference",
    "EmergencyAccount",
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
    "StageSetting",
    "SyncJob",
    "SystemSetting",
    "Ticket",
    "TicketComment",
    "TicketEvent",
    "TicketFieldMap",
    "TicketRule",
    "User",
    "UserRole",
    "UserSession",
]  # fmt: skip
