"""Checks on where a connection may go."""

import socket
from ipaddress import ip_address
from urllib.parse import urlsplit


class AddressRefused(Exception):
    """The message is safe to show."""

    temporary = False


class AddressUnknown(AddressRefused):
    temporary = True


def refuse_internal_address(url: str) -> None:
    """The name was checked when it was entered. DNS may answer differently today."""
    parts = urlsplit(url)
    try:
        found = {a[4][0] for a in socket.getaddrinfo(parts.hostname, parts.port or 443, type=socket.SOCK_STREAM)}
    except OSError as exc:
        raise AddressUnknown("The host name cannot be found.") from exc
    for address in found:
        ip = ip_address(str(address).split("%")[0])
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise AddressRefused("The host name leads to an address that is not allowed.")
