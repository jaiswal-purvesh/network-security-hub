"""The settings an administrator can change at run time. Security settings stay in the environment."""

from dataclasses import dataclass
from typing import Annotated, Any

from pydantic import Field, StrictBool, StrictInt, StringConstraints, TypeAdapter


@dataclass(frozen=True)
class SettingDefinition:
    key: str
    label: str
    description: str
    kind: str  # "text" or "number": tells the screen which input to draw. "switch" has a screen of its own
    default: Any
    validator: TypeAdapter[Any]


_list = TypeAdapter(Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)])
_NAME = r"^$|^[A-Za-z0-9_.][A-Za-z0-9 ._-]{0,30}$"
_name = TypeAdapter(Annotated[str, StringConstraints(strip_whitespace=True, pattern=_NAME)])
_days = TypeAdapter(Annotated[StrictInt, Field(ge=7, le=3650)])

DEFINITIONS: dict[str, SettingDefinition] = {
    d.key: d
    for d in (
        SettingDefinition(
            "ui.announcement",
            "Announcement",
            "Shown to everyone at the top of each page. Leave empty for none.",
            "text",
            "",
            TypeAdapter(Annotated[str, StringConstraints(strip_whitespace=True, max_length=300)]),
        ),
        SettingDefinition(
            "access.limit_by_device_group",
            "Limit access by device group",
            "Everyone except platform administrators sees only the device groups of their access rules.",
            "switch",
            False,
            TypeAdapter(StrictBool),
        ),
        SettingDefinition(
            "assessment.internet_zones",
            "Zones that face the internet",
            "Zone names, separated by commas. The security checks treat them, and the zone any, as the internet.",
            "text",
            "untrust, internet, outside, external, wan",
            _list,
        ),
        SettingDefinition(
            "assessment.ticket_prefixes",
            "Ticket number prefixes",
            "Separated by commas. A number such as CHG0040112 in a rule description counts as its justification.",
            "text",
            "CHG, RITM, REQ, INC",
            _list,
        ),
        SettingDefinition(
            "changes.profile_group",
            "Security profile group for new rules",
            "Name of a profile group on Panorama. Every rule made by a change request gets it. Empty means none.",
            "text",
            "",
            _name,
        ),
        SettingDefinition(
            "changes.log_setting",
            "Log forwarding profile for new rules",
            "Name of a log forwarding profile on Panorama. Empty means that the rule only logs on the firewall.",
            "text",
            "",
            _name,
        ),
        SettingDefinition(
            "changes.approval_days",
            "Approval stays valid (days)",
            "Counted from the implementation date. After that, the request has to be submitted again.",
            "number",
            14,
            TypeAdapter(Annotated[StrictInt, Field(ge=1, le=90)]),
        ),
        SettingDefinition(
            "retention.notifications_days",
            "Keep notifications (days)",
            "Older notifications are deleted by the nightly clean-up.",
            "number",
            90,
            _days,
        ),
        SettingDefinition(
            "retention.health_days",
            "Keep firewall health history (days)",
            "Older readings are deleted by the nightly clean-up.",
            "number",
            90,
            _days,
        ),
        SettingDefinition(
            "retention.rule_history_days",
            "Keep rule history (days)",
            "Older changes of firewall rules are deleted by the nightly clean-up. The rules stay.",
            "number",
            1095,
            _days,
        ),
        SettingDefinition(
            "retention.policy_snapshots_days",
            "Keep policy copies (days)",
            "Older copies are deleted by the nightly clean-up. The newest copy of each system always stays.",
            "number",
            365,
            _days,
        ),
        SettingDefinition(
            "retention.sync_jobs_days",
            "Keep job history (days)",
            "Older finished jobs are deleted by the nightly clean-up.",
            "number",
            180,
            _days,
        ),
    )
}
