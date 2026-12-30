"""Rules about firewall health and support. Pure functions."""

from dataclasses import dataclass
from datetime import date

from connectors.contracts import HealthReading

ENVIRONMENTS = {
    "production": "Production",
    "dr": "Disaster recovery",
    "uat": "UAT",
    "test": "Test",
    "development": "Development",
    "lab": "Lab",
}

# Percent. (warning, critical)
LIMITS = {
    "management_cpu": ("Management CPU", 80, 95),
    "dataplane_cpu": ("Dataplane CPU", 80, 95),
    "disk_used": ("System disk", 85, 95),
    "session_use": ("Session table", 80, 95),
}
_RANK = {"good": 0, "warning": 1, "critical": 2}


def session_use(r: HealthReading) -> float | None:
    if r.sessions is None or not r.sessions_max:
        return None
    return round(100 * r.sessions / r.sessions_max, 1)


def judge(r: HealthReading) -> tuple[str, list[str]]:
    """good, warning, critical, or unknown when nothing could be read."""
    status, reasons, known = "good", [], False
    for key, (label, warning, critical) in LIMITS.items():
        value = session_use(r) if key == "session_use" else getattr(r, key)
        if value is None:
            continue
        known = True
        level = "critical" if value >= critical else "warning" if value >= warning else "good"
        if level != "good":
            reasons.append(f"{label} at {value:g}%")
        if _RANK[level] > _RANK[status]:
            status = level
    return (status, reasons) if known else ("unknown", ["No reading could be taken"])


@dataclass(frozen=True)
class Support:
    status: str  # supported, ending_soon, extended_only, ended, unknown
    ends_on: date | None


# https://www.paloaltonetworks.com/services/support/end-of-life-announcements/end-of-life-summary
# Read on 2026-12-30. (end of standard support, end of extended support)
_PANOS_SUPPORT: dict[str, tuple[date, date | None]] = {
    "12.2": (date(2029, 7, 30), date(2030, 7, 30)),
    "12.1": (date(2028, 8, 28), date(2029, 8, 28)),
    "11.2": (date(2027, 5, 2), date(2027, 8, 31)),
    "11.1": (date(2027, 5, 3), date(2027, 8, 31)),
    "11.0": (date(2024, 11, 17), None),
    "10.2": (date(2025, 8, 27), date(2027, 3, 31)),
    "10.1": (date(2024, 12, 1), date(2026, 3, 31)),
}
ENDING_SOON_DAYS = 180


def support(version: str, today: date) -> Support:
    dates = _PANOS_SUPPORT.get(".".join(version.split(".")[:2]))
    if dates is None:
        return Support("unknown", None)
    standard, extended = dates
    if today <= standard:
        return Support("ending_soon" if (standard - today).days <= ENDING_SOON_DAYS else "supported", standard)
    if extended and today <= extended:
        return Support("extended_only", extended)
    return Support("ended", extended or standard)
