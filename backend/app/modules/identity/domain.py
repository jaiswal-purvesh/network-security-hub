"""Permissions, built-in roles and the rules about who may hold what. No database, no web."""

import uuid
from dataclasses import dataclass, field
from datetime import datetime

PERMISSIONS: dict[str, str] = {
    "firewall:view": "View firewalls, device groups and health",
    "inventory:edit": "Add and import firewalls, and edit details such as location and rule owner",
    "policy:view": "View security rules, NAT rules and objects",
    "analysis:view": "View findings, hit counts and zero-hit rules",
    "finding:manage": "Assign, comment on and work on findings, and start an assessment",
    "assessment:manage": "Change the security checks",
    "data:export": "Export data to a file",
    "backup:view": "View the list of configuration backups",
    "backup:create": "Start a configuration backup",
    "backup:download": "Download a configuration backup",
    "exception:create": "Request a risk exception",
    "exception:approve": "Approve a risk exception",
    "change:view": "View change requests",
    "change:create": "Create and plan a change",
    "change:decide": "Decide on a change as the owner of its application",
    "change:approve": "Approve or reject a change",
    "change:implement": "Prepare the deployment or the rollback of an approved change",
    "change:release": "Release a prepared deployment to the firewalls",
    "change:configure": "Set up application owners and approval stages",
    "ticket:view": "View ServiceNow tickets",
    "ticket:manage": "Bring in, refresh and pause ServiceNow tickets",
    "ticket:comment": "Write a work note to a ServiceNow ticket",
    "ticket:configure": "Set where each ticket field is found in ServiceNow",
    "network:view": "View the network map and find a path",
    "network:manage": "Import and delete networks on the network map",
    "standards:manage": "Set the network standards that rules are checked against",
    "integration:view": "View integrations and their status",
    "integration:manage": "Add, edit and remove integrations",
    "integration:sync": "Start a synchronisation",
    "job:view": "View background jobs",
    "job:run": "Start platform maintenance jobs",
    "user:view": "View users and roles",
    "user:manage": "Enable users and assign roles",
    "audit:view": "View and verify the audit log",
    "settings:view": "View platform settings and system status",
    "settings:manage": "Change platform settings",
}

# Any change with one of these needs a multi-factor check from the last few minutes.
FRESH_MFA = frozenset(
    {
        "user:manage",
        "integration:manage",
        "exception:approve",
        "assessment:manage",
        "settings:manage",
        "change:decide",
        "change:approve",
        "change:implement",
        "change:release",
        "change:configure",
        "ticket:configure",
        "network:manage",
        "standards:manage",
    }
)
EMERGENCY_TENANT = "emergency"

_READ = {"firewall:view", "policy:view", "analysis:view", "backup:view", "change:view", "ticket:view", "network:view"}


@dataclass(frozen=True)
class RoleDefinition:
    code: str
    name: str
    description: str
    permissions: frozenset[str]


ROLES: tuple[RoleDefinition, ...] = (
    RoleDefinition(
        "platform_admin",
        "Platform Admin",
        "Runs the platform. Cannot approve or implement a change.",
        frozenset(
            _READ
            | {
                "inventory:edit",
                "assessment:manage",
                "backup:create",
                "integration:view",
                "integration:manage",
                "integration:sync",
                "job:view",
                "job:run",
                "user:view",
                "user:manage",
                "audit:view",
                "settings:view",
                "settings:manage",
                "change:configure",
                "ticket:configure",
                "network:manage",
                "standards:manage",
            }
        ),
    ),
    RoleDefinition(
        "firewall_engineer",
        "Firewall Engineer",
        "Requests, prepares and releases changes. Cannot approve them.",
        frozenset(
            _READ
            | {
                "inventory:edit",
                "finding:manage",
                "data:export",
                "backup:create",
                "backup:download",
                "exception:create",
                "change:create",
                "change:implement",
                "change:release",
                "change:decide",
                "ticket:manage",
                "network:manage",
                "ticket:comment",
                "integration:view",
                "integration:sync",
                "job:view",
            }
        ),
    ),
    RoleDefinition(
        "change_approver",
        "Change Approver",
        "Approves changes and risk exceptions. Cannot create them.",
        frozenset(
            _READ
            | {
                "data:export",
                "exception:approve",
                "change:approve",
                "change:decide",
                "change:release",
                "ticket:comment",
            }
        ),
    ),
    RoleDefinition(
        "security_analyst",
        "Security Analyst",
        "Reviews findings, requests exceptions and changes.",
        frozenset(
            _READ
            | {
                "data:export",
                "exception:create",
                "change:create",
                "finding:manage",
                "assessment:manage",
                "change:decide",
                "ticket:comment",
            }
        ),
    ),
    RoleDefinition(
        "auditor",
        "Auditor",
        "Reads everything, including the audit log. Changes nothing.",
        frozenset(_READ | {"data:export", "integration:view", "job:view", "user:view", "audit:view"}),
    ),
    RoleDefinition(
        "viewer",
        "Viewer",
        "Reads inventory, findings and changes. Decides for applications they own.",
        frozenset(_READ | {"change:decide"}),
    ),
)
ROLE_CODES = frozenset(r.code for r in ROLES)

# No single role may hold both halves of one of these pairs.
SEPARATED_DUTIES = (
    ("change:create", "change:approve"),
    ("change:implement", "change:approve"),
    ("change:configure", "change:approve"),
    ("change:configure", "change:release"),
    ("exception:create", "exception:approve"),
    ("user:manage", "change:approve"),
)


@dataclass(frozen=True)
class Principal:
    """The signed-in user for one request."""

    user_id: uuid.UUID
    session_id: uuid.UUID
    email: str
    display_name: str
    roles: tuple[str, ...]
    permissions: frozenset[str] = field(repr=False)
    ip_address: str | None = None
    method: str = "entra"
    session_ends_at: datetime | None = None
    mfa_at: datetime | None = None
    groups: frozenset[str] = frozenset()
    # Device groups this user works in, with everything below them. None means all firewalls.
    own_scopes: frozenset[uuid.UUID] | None = None

    @property
    def limited(self) -> bool:
        return self.own_scopes is not None

    def works_in(self, scope_id: uuid.UUID) -> bool:
        return self.own_scopes is None or scope_id in self.own_scopes

    def can(self, permission: str) -> bool:
        return permission in self.permissions


def roles_from_groups(groups: list[str], role_map: dict[str, str]) -> set[str]:
    """Entra group ids to role codes. Unknown groups and unknown role codes give nothing."""
    wanted = {k.lower(): v for k, v in role_map.items()}
    return {role for g in groups if (role := wanted.get(g.lower())) in ROLE_CODES}


def safe_return_path(value: str | None) -> str:
    """Only a path inside this application, never another site."""
    if (
        not value
        or not value.startswith("/")
        or value.startswith(("//", "/api/"))
        or "\\" in value
        or any(ord(c) < 32 for c in value)
        or len(value) > 500
    ):
        return "/"
    return value
