"""The words and rules of a change request. No database, no web."""

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from typing import Any, Literal

ChangeType = Literal["add", "modify", "disable", "remove"]
CHANGE_TYPES = ("add", "modify", "disable", "remove")
PRIORITIES = ("low", "normal", "high", "critical")
PROTOCOLS = ("tcp", "udp", "icmp")

STATUSES = (
    "draft",
    "in_review",
    "rejected",
    "approved",
    "deploying",
    "deployed",  # verified on Panorama and on every firewall. Nothing else may be called a success
    "incomplete",  # something was written, and the result is partly missing or not proven
    "failed",  # nothing was changed
    "rolling_back",
    "rolled_back",
    "cancelled",
)
EDITABLE = ("draft", "rejected")
# A change in one of these can still touch its rule, so a second change to the same rule has to wait.
ACTIVE = ("in_review", "approved", "deploying", "incomplete", "rolling_back")

KINDS = ("deploy", "push", "rollback")
DEPLOYMENT_STATUSES = (
    "preparing",  # the preview is being made from the live configuration
    "blocked",  # the preview found a reason not to go on
    "ready",  # waits for a second person
    "released",
    "running",
    "succeeded",
    "incomplete",
    "failed",
    "discarded",
)
OPEN_DEPLOYMENTS = ("preparing", "ready", "released", "running")

STAGES = ("application_owner", "security", "network", "change_management")
TICKET = re.compile(r"^CHG\d{4,12}$")

# What an approver approves. A change in any of these makes earlier approvals worthless.
APPROVED_FIELDS = (
    "change_type", "emergency", "application_id", "environment", "sources", "destinations", "protocol", "ports",
    "applications", "source_zones", "destination_zones", "scope_id", "targets", "rule_id", "rule_fingerprint",
    "business_justification", "priority", "implementation_at", "expires_on", "implementation_plan", "rollback_plan",
)  # fmt: skip


def digest(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def content_hash(change: Any) -> str:
    values = {}
    for name in APPROVED_FIELDS:
        value = getattr(change, name)
        # The database gives times back in UTC, whatever zone they were entered in.
        values[name] = value.timestamp() if hasattr(value, "timestamp") else value
    return digest(values)


# Everything that makes a rule what it is, on Panorama and in the Hub.
RULE_FIELDS = (
    "name", "rule_type", "source_zones", "sources", "destination_zones", "destinations", "applications", "services",
    "action", "security_profile", "enabled", "description", "tags", "negate_source", "negate_destination", "targets",
    "target_negate", "provider_attributes",
)  # fmt: skip


def rule_facts(rule: Any) -> dict[str, Any]:
    """Of a rule read from Panorama or stored in the Hub. Both have the same field names."""
    get = rule.get if isinstance(rule, Mapping) else lambda n: getattr(rule, n)
    return {n: list(v) if isinstance(v := get(n), tuple | list) else v for n in RULE_FIELDS}


def fingerprint(rule: Any) -> str:
    return digest(rule_facts(rule))


def rule_name(code: str, application: str) -> str:
    """Unique through the request number, and readable through the application."""
    slug = re.sub(r"[^A-Za-z0-9]+", "-", application).strip("-").upper()
    return f"{code}-{slug}"[:63].rstrip("-")


def service_name(protocol: str, ports: str) -> str:
    name = f"HUB-{protocol}-{ports.replace(',', '_')}"
    return name if len(name) <= 63 else f"HUB-{protocol}-{digest(ports)[:16]}"


def approvals_complete(change: Any, stages: Iterable[Any]) -> str | None:
    """None when the change may be deployed, or the reason why not. Asked again right before every write."""
    current = [s for s in stages if s.round == change.round]
    needed = [s for s in current if s.timing == "before"]
    if len(needed) < 2:
        return "Fewer than two approval stages are set for this change."
    wanted = content_hash(change)
    people = set()
    for s in needed:
        if s.status != "approved" or s.decided_by_id is None:
            return f"The approval by {s.name} is missing."
        if s.content_hash != wanted:
            return f"The request changed after the approval by {s.name}."
        if s.decided_by_id == change.requester_id:
            return "The requester cannot approve the request."
        people.add(s.decided_by_id)
    if len(people) != len(needed):
        return "One person approved more than one stage."
    if any(s.status == "rejected" for s in current):
        return "A stage was rejected."
    return None
