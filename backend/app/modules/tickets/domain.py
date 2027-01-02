"""What a requested item (RITM) means to the Hub. No database, no web, no ServiceNow."""

import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Literal

from app.modules.tickets.rules import RULE_CODES

# Answered by the rules when a ticket has a table of rules.
IN_RULES = ("sources", "destinations", "protocol", "ports")

# The state of the work in the Hub. The ticket's own state in ServiceNow is a separate field.
STATUSES: dict[str, str] = {
    "imported": "Imported",
    "details_retrieved": "Details Retrieved",
    "pending_validation": "Pending Validation",
    "validation_passed": "Validation Passed",
    "validation_failed": "Validation Failed",
    "pending_network_approval": "Pending Network Approval",
    "network_approved": "Network Approved",
    "poa_generated": "POA Generated",
    "pending_poa_approval": "Pending POA Approval",
    "poa_approved": "POA Approved",
    "scheduled": "Scheduled",
    "deployment_in_progress": "Deployment In Progress",
    "deployment_successful": "Deployment Successful",
    "deployment_failed": "Deployment Failed",
    "rollback_in_progress": "Rollback In Progress",
    "rolled_back": "Rolled Back",
    "rejected": "Rejected",
    "on_hold": "On Hold",
}
# Finished work. The schedule no longer reads these tickets.
FINISHED = ("deployment_successful", "rolled_back", "rejected")
# While a ticket is here, a change in the network or the standards leads to a new validation.
VALIDATED = ("details_retrieved", "pending_validation", "validation_passed", "validation_failed")
# Nobody may pause a ticket while a firewall is being changed.
NOT_PAUSABLE = ("deployment_in_progress", "rollback_in_progress", "on_hold", *FINISHED)
MAX_NUMBERS = 500
NUMBER = re.compile(r"^RITM\d{5,12}$")
SOURCE = re.compile(r"^[a-z][a-z0-9_]{0,79}(\.[a-z][a-z0-9_]{0,79}){0,3}$")

Kind = Literal["text", "list", "date", "environment"]


@dataclass(frozen=True)
class FieldDefinition:
    code: str
    label: str
    kind: Kind = "text"
    limit: int = 200
    needed: bool = False  # without it nobody can plan the firewall change
    default: str = ""  # where a standard ServiceNow keeps it. Order form answers have no standard name.


FIELDS: tuple[FieldDefinition, ...] = (
    FieldDefinition("request_number", "Request number", limit=40, default="request.number"),
    FieldDefinition("short_description", "Short description", limit=500, default="short_description"),
    FieldDefinition("servicenow_state", "Ticket status", limit=80, default="state"),
    FieldDefinition("requested_by", "Requested by", needed=True, default="request.requested_for"),
    FieldDefinition("requested_by_email", "Requester's email", limit=320, default="request.requested_for.email"),
    FieldDefinition("assignment_group", "Assignment group", default="assignment_group"),
    FieldDefinition("application", "Application", needed=True),
    FieldDefinition("business_justification", "Business justification", limit=4000, needed=True),
    FieldDefinition("sources", "Source IP or CIDR", kind="list", needed=True),
    FieldDefinition("source_network", "Source subnet, VNet or VPC"),
    FieldDefinition("destinations", "Destination IP or CIDR", kind="list", needed=True),
    FieldDefinition("destination_network", "Destination subnet, VNet or VPC"),
    FieldDefinition("protocol", "Protocol", limit=60, needed=True),
    FieldDefinition("ports", "Destination port", limit=500, needed=True),
    FieldDefinition("environment", "Environment", kind="environment", needed=True),
    FieldDefinition("start_on", "Requested start date", kind="date"),
    FieldDefinition("end_on", "Requested end date", kind="date"),
    FieldDefinition("criticality", "Business criticality", limit=60),
    FieldDefinition("additional_requirements", "Additional network requirements", limit=4000),
)
BY_CODE = {f.code: f for f in FIELDS}
DEFAULT_MAP = {f.code: f.default for f in FIELDS}
# How the simulated order form names its answers.
SIMULATED_MAP = DEFAULT_MAP | {
    "application": "variables.application_name",
    "business_justification": "variables.business_justification",
    "sources": "variables.source_ip",
    "source_network": "variables.source_network",
    "destinations": "variables.destination_ip",
    "destination_network": "variables.destination_network",
    "protocol": "variables.protocol",
    "ports": "variables.destination_port",
    "environment": "variables.environment",
    "start_on": "variables.start_date",
    "end_on": "variables.end_date",
    "criticality": "variables.business_criticality",
    "additional_requirements": "variables.additional_requirements",
}
_ENVIRONMENTS = {
    "production": "production", "prod": "production", "prd": "production", "live": "production",
    "dr": "dr", "disaster recovery": "dr", "uat": "uat", "test": "test", "testing": "test", "sit": "test",
    "development": "development", "dev": "development", "lab": "lab", "sandbox": "lab",
}  # fmt: skip
_MAX_ITEMS = 200


@dataclass
class Parsed:
    values: dict[str, Any] = field(default_factory=dict)
    missing: list[str] = field(default_factory=list)  # field codes
    problems: list[str] = field(default_factory=list)  # for people
    original: list[dict[str, str]] = field(default_factory=list)


def check_rule_map(given: Mapping[str, str]) -> dict[str, str]:
    """`table` is the internal name of the variable set, the others are names of its questions. All may be empty."""
    if unknown := set(given) - {"table", *RULE_CODES}:
        raise ValueError(f"Unknown rule field {sorted(unknown)[0]}")
    result = {code: given.get(code, "").strip() for code in ("table", *RULE_CODES)}
    for name in result.values():
        if name and not re.fullmatch(r"[A-Za-z0-9_]{1,80}", name):
            raise ValueError("The name of a table or question has only letters, digits and underscores")
    return result


def check_map(given: Mapping[str, str]) -> dict[str, str]:
    """Every known field, with where it comes from. Empty means that ServiceNow does not have it."""
    if unknown := set(given) - set(BY_CODE):
        raise ValueError(f"Unknown field {sorted(unknown)[0]}")
    result = {code: given.get(code, "").strip() for code in BY_CODE}
    for code, source in result.items():
        if source and not SOURCE.match(source):
            raise ValueError(
                f"{BY_CODE[code].label}: use the name of a column, or variables. and the name of the question"
            )
    return result


def parse(
    record: Mapping[str, Mapping[str, str]], field_map: Mapping[str, str], *, in_rules: Collection[str] = ()
) -> Parsed:
    """Takes over what the ticket says. Nothing is guessed: what is unclear is reported.

    `in_rules` names the fields that the rules of the ticket answer, so the ticket itself does not need them.
    """
    out = Parsed()
    for definition in FIELDS:
        code, source = definition.code, field_map.get(definition.code, "")
        found = record.get(source) if source else None
        shown = (found.get("display_value") or found.get("value") or "").strip() if found else ""
        stored = (found.get("value") or "").strip() if found else ""
        if source:
            out.original.append({"code": code, "label": definition.label, "source": source, "value": shown[:4000]})
            if found is None and code not in in_rules:
                out.problems.append(f"{definition.label}: ServiceNow did not return {source}")
        out.values[code] = _convert(definition, shown, stored, [] if code in in_rules else out.problems)
        if definition.needed and code not in in_rules and not out.values[code] and not _may_be_empty(code, out.values):
            out.missing.append(code)
    return out


def _may_be_empty(code: str, values: Mapping[str, Any]) -> bool:
    return code == "ports" and str(values.get("protocol", "")).lower().startswith("icmp")


def _convert(definition: FieldDefinition, shown: str, stored: str, problems: list[str]) -> Any:
    if definition.kind == "list":
        items = list(dict.fromkeys(x[:200] for x in re.split(r"[\s,;]+", shown) if x))
        if len(items) > _MAX_ITEMS:
            problems.append(f"{definition.label}: only the first {_MAX_ITEMS} of {len(items)} entries are kept")
        return items[:_MAX_ITEMS]
    if definition.kind == "date":
        if not shown:
            return None
        # The display value carries the day as people see it; the stored one is in UTC.
        for text in (shown, stored):
            try:
                return date.fromisoformat(text[:10])
            except ValueError:
                continue
        problems.append(f"{definition.label}: “{shown[:60]}” is not a date the Hub understands")
        return None
    if definition.kind == "environment":
        if not shown:
            return None
        code = _ENVIRONMENTS.get(shown.lower())
        if code is None:
            problems.append(f"{definition.label}: “{shown[:60]}” is not an environment the Hub knows")
        return code
    if len(shown) > definition.limit:
        problems.append(f"{definition.label}: the text was longer than {definition.limit} characters and was cut")
    return shown[: definition.limit]


@dataclass(frozen=True)
class Numbers:
    valid: tuple[str, ...]
    repeated: tuple[str, ...]
    invalid: tuple[str, ...]


def read_numbers(texts: Iterable[str]) -> Numbers:
    valid: dict[str, None] = {}
    repeated: dict[str, None] = {}
    invalid: dict[str, None] = {}
    for text in texts:
        number = re.sub(r"\s+", "", text).lstrip("'").upper()
        if not number:
            continue
        if not NUMBER.match(number):
            invalid[text.strip()[:60]] = None
        elif number in valid:
            repeated[number] = None
        else:
            valid[number] = None
    return Numbers(tuple(valid), tuple(repeated), tuple(invalid))
