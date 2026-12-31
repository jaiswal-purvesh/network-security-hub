"""PAN-OS XML API client that can only read.

It sends two kinds of request: operational `show` commands, and `type=config&action=show`, which reads the
active configuration. There is no code path for anything else, whatever rights the API key has.
`WritingClient` adds one, and only the executor makes such a client.
"""

import ssl
import time
from xml.etree.ElementTree import Element

import httpx
from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import ParseError, fromstring

from connectors.contracts import AuthenticationFailed, ConnectorError, UnexpectedAnswer, Unreachable

MAX_ANSWER_BYTES = 64 * 1024 * 1024
_AUTH_CODES = {"16", "22", "403", "401"}
_CONFIG_ROOTS = ("/config/shared/", "/config/devices/entry[@name='localhost.localdomain']/")


class NotThere(UnexpectedAnswer):
    """The part of the configuration does not exist. Empty rulebases and lists are simply absent."""


def tls_context(ca_certificate: str | None) -> ssl.SSLContext:
    """Always verifies. A private certificate authority is added, never skipped."""
    context = ssl.create_default_context()
    # Python 3.13 also demands optional fields that many company certificate authorities leave out.
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    if ca_certificate:
        context.load_verify_locations(cadata=ca_certificate)
    return context


class PanosClient:
    def __init__(self, base_url: str, api_key: str, http: httpx.Client, *, retry_wait: float = 1.0):
        self._url = f"{base_url.rstrip('/')}/api/"
        self._headers = {"X-PAN-KEY": api_key}  # a header, so the key never appears in a URL or access log
        self._http = http
        self._retry_wait = retry_wait

    def show(self, command: str, *, target: str | None = None) -> Element:
        """Run one show command and return the <result> element."""
        if fromstring(command).tag != "show":
            raise ValueError("Only show commands are allowed")
        data = {"type": "op", "cmd": command}
        if target:
            data["target"] = target  # Panorama passes the command on to this managed firewall
        return self._with_retries(data)

    def _config(self, xpath: str) -> Element | None:
        if not xpath.startswith(_CONFIG_ROOTS):
            raise ValueError("Only the shared and device configuration may be read")
        try:
            result = self._with_retries({"type": "config", "action": "show", "xpath": xpath})
        except NotThere:
            return None
        return result

    def read_config(self, xpath: str) -> Element | None:
        """One part of the active configuration, or None when it does not exist."""
        result = self._config(xpath)
        return next(iter(result), None) if result is not None else None

    def read_names(self, xpath: str) -> list[str]:
        """The names of the entries in a list, without what is in them."""
        result = self._config(f"{xpath}/entry/@name")
        return [name for e in (result if result is not None else ()) if (name := e.get("name"))]

    def change(self, data: dict[str, str]) -> Element:
        raise ConnectorError("This connection can only read.")

    def _with_retries(self, data: dict[str, str]) -> Element:
        for attempt in (1, 2, 3):
            try:
                return self._send(data)
            except Unreachable:
                if attempt == 3:
                    raise
                time.sleep(self._retry_wait * attempt)
        raise AssertionError("unreachable")

    def _send(self, data: dict[str, str]) -> Element:
        return self._result(self._exchange(data))

    def _exchange(self, data: dict[str, str]) -> Element:
        """One request, one answer, no second attempt."""
        try:
            with self._http.stream("POST", self._url, data=data, headers=self._headers) as response:
                body = bytearray()
                for chunk in response.iter_bytes():
                    body += chunk
                    if len(body) > MAX_ANSWER_BYTES:
                        raise UnexpectedAnswer("The answer is larger than the Hub accepts.")
                status = response.status_code
        except httpx.TimeoutException as exc:
            raise Unreachable("The system did not answer in time.") from exc
        except httpx.ConnectError as exc:
            if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                raise ConnectorError(
                    "The system's certificate is not trusted. Add its certificate authority to the integration."
                ) from exc
            raise Unreachable("No connection to the system. Check the address and the network path.") from exc
        except httpx.HTTPError as exc:
            raise Unreachable("The connection to the system was interrupted.") from exc
        if status in (401, 403):
            raise AuthenticationFailed("The system refused the API key.")
        if status >= 500 and not body.lstrip().startswith(b"<"):
            raise Unreachable(f"The system answered with status {status}.")
        return self._parse(bytes(body))

    @staticmethod
    def _parse(body: bytes) -> Element:
        try:
            root = fromstring(body)
        except (ParseError, DefusedXmlException, ValueError) as exc:
            raise UnexpectedAnswer("The system did not answer with valid XML. Is the address right?") from exc
        if root.tag != "response":
            raise UnexpectedAnswer("The answer does not come from a PAN-OS API.")
        if root.get("status") != "success":
            if root.get("code") in _AUTH_CODES:
                raise AuthenticationFailed("The system refused the API key, or the key may not run this command.")
            text = " ".join(t.strip() for m in root.iter("msg") for t in m.itertext() if t.strip())
            if "no such node" in text.lower():
                raise NotThere("This part of the configuration does not exist.")
            raise UnexpectedAnswer(f"The system refused the command: {text[:200] or 'no reason given'}")
        return root

    @staticmethod
    def _result(root: Element) -> Element:
        result = root.find("result")
        if root.get("code") == "7":
            raise NotThere("This part of the configuration does not exist.")
        if result is None:
            raise UnexpectedAnswer("The answer holds no result.")
        return result


class WritingClient(PanosClient):
    """For connectors/panos/writer.py, which decides what may be sent."""

    def change(self, data: dict[str, str]) -> Element:
        return self._exchange(data)
