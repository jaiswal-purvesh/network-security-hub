"""Request id, request log, origin check and security headers."""

import re
import time
import uuid

import structlog
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.config import get_settings
from app.core.errors import problem, unexpected
from app.core.logging import request_id_var

log = structlog.get_logger("app.request")
_VALID_ID = re.compile(r"^[A-Za-z0-9-]{8,64}$")
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


class RequestContextMiddleware:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        incoming = Headers(scope=scope).get("x-request-id", "")
        rid = incoming if _VALID_ID.match(incoming) else str(uuid.uuid4())
        token = request_id_var.set(rid)
        started = time.perf_counter()
        status = 500
        started_sending = False

        async def send_wrapped(message: Message) -> None:
            nonlocal status, started_sending
            if message["type"] == "http.response.start":
                started_sending = True
                status = message["status"]
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = rid
                headers["X-Content-Type-Options"] = "nosniff"
                headers["Referrer-Policy"] = "same-origin"
                headers.setdefault("Cache-Control", "no-store")
            await send(message)

        try:
            await self.app(scope, receive, send_wrapped)
        except Exception as exc:
            if started_sending:
                raise  # too late for another answer
            await unexpected(exc)(scope, receive, send_wrapped)
        finally:
            if not scope["path"].startswith("/health"):
                log.info(
                    "request",
                    method=scope["method"],
                    path=scope["path"],
                    status=status,
                    duration_ms=round((time.perf_counter() - started) * 1000, 1),
                    client=scope["client"][0] if scope.get("client") else None,
                )
            request_id_var.reset(token)


class CsrfMiddleware:
    """Changes need a custom header and, when the browser sends one, a matching Origin.

    Another site cannot add the header without a CORS preflight, and this API answers none.
    """

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["method"] not in _SAFE_METHODS:
            headers = Headers(scope=scope)
            origin = headers.get("origin")
            if headers.get("x-requested-with") != "nsh" or (
                origin is not None and origin != get_settings().public_base_url
            ):
                response = problem(403, "csrf_failed", "The request did not come from this application.")
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)
