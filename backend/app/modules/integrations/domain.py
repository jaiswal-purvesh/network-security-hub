"""What can be connected, in which phase, and which addresses are acceptable."""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class IntegrationType:
    code: str
    name: str
    phase: int
    needs_address: bool
    # Turned on in the phase that delivers a working connector. Nothing pretends to connect before that.
    connector_available: bool = False


TYPES: dict[str, IntegrationType] = {
    t.code: t
    for t in (
        IntegrationType("panorama", "Palo Alto Panorama", 3, True, connector_available=True),
        IntegrationType("panos", "Palo Alto firewall (standalone)", 3, True, connector_available=True),
        IntegrationType("servicenow", "ServiceNow", 5, True, connector_available=True),
        IntegrationType("scm", "Strata Cloud Manager", 4, False),
        IntegrationType("fortigate", "FortiGate firewall", 4, True),
        IntegrationType("azure_firewall", "Azure Firewall", 4, False),
        IntegrationType("aws", "Amazon Web Services", 8, False),
        IntegrationType("azure", "Microsoft Azure", 8, False),
        IntegrationType("oci", "Oracle Cloud Infrastructure", 8, False),
        IntegrationType("gcp", "Google Cloud Platform", 8, False),
        IntegrationType("akamai", "Akamai", 8, False),
    )
}

_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
_BLOCKED_HOSTS = {"localhost", "metadata", "metadata.google.internal"}


def check_base_url(value: str) -> str:
    """Accept https://host[:port] only. Blocks this server itself and cloud metadata addresses.

    Names are checked again when a connector resolves them, because DNS can change later.
    """
    parts = urlsplit(value.strip())
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("The port is not valid") from exc
    if parts.scheme != "https":
        raise ValueError("The address must start with https://")
    if parts.username or parts.password:
        raise ValueError("Do not put credentials in the address")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("Give only the host name, without a path")
    host = (parts.hostname or "").rstrip(".").lower()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        labels = host.split(".")
        # A purely numeric last label is an IP address in disguise, such as 2130706433.
        if not all(_LABEL.match(x) for x in labels) or labels[-1].isdigit() or labels[-1].startswith("0x"):
            raise ValueError("The host name is not valid") from None
        if host in _BLOCKED_HOSTS or host.endswith(".localhost"):
            raise ValueError("This address is not allowed") from None
    else:
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            raise ValueError("This address is not allowed")
        host = f"[{ip}]" if ip.version == 6 else str(ip)
    return f"https://{host}" + (f":{port}" if port and port != 443 else "")
