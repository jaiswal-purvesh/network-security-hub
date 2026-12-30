"""One error format for the whole API: application/problem+json (RFC 9457)."""

from typing import Any

import structlog
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import OperationalError
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.logging import request_id_var

log = structlog.get_logger(__name__)


class AppError(Exception):
    """An expected failure with a stable code and a message that is safe to show."""

    status = 400
    code = "bad_request"

    def __init__(self, detail: str, *, code: str | None = None, extra: dict[str, Any] | None = None):
        super().__init__(detail)
        self.detail = detail
        self.code = code or self.code
        self.extra = extra or {}


class NotAuthenticated(AppError):
    status, code = 401, "not_authenticated"


class PermissionDenied(AppError):
    status, code = 403, "permission_denied"


class NotFound(AppError):
    status, code = 404, "not_found"


class Conflict(AppError):
    status, code = 409, "conflict"


class PreconditionFailed(AppError):
    status, code = 412, "version_mismatch"


class PreconditionRequired(AppError):
    status, code = 428, "version_required"


class Unprocessable(AppError):
    status, code = 422, "validation_failed"


class ServiceUnavailable(AppError):
    status, code = 503, "service_unavailable"


_TITLES = {
    400: "Bad request",
    401: "Not signed in",
    403: "Not allowed",
    404: "Not found",
    405: "Method not allowed",
    409: "Conflict",
    412: "Changed by someone else",
    422: "Invalid input",
    428: "Version required",
    500: "Internal error",
    503: "Service unavailable",
}


def problem(status: int, code: str, detail: str, **extra: Any) -> JSONResponse:
    body = {
        "type": f"urn:nsh:error:{code}",
        "title": _TITLES.get(status, "Error"),
        "status": status,
        "code": code,
        "detail": detail,
        "request_id": request_id_var.get(),
        **extra,
    }
    return JSONResponse(body, status_code=status, media_type="application/problem+json")


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error(_: Request, exc: AppError) -> JSONResponse:
        return problem(exc.status, exc.code, exc.detail, **exc.extra)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        # The rejected input is left out on purpose: it could contain a secret.
        errors = [
            {"field": ".".join(str(p) for p in e["loc"] if p != "body"), "message": e["msg"]} for e in exc.errors()
        ]
        return problem(422, "validation_failed", "Some fields are not valid.", errors=errors)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        codes = {404: "not_found", 405: "method_not_allowed"}
        return problem(exc.status_code, codes.get(exc.status_code, "http_error"), str(exc.detail))

    @app.exception_handler(OperationalError)
    async def _database(_: Request, exc: OperationalError) -> JSONResponse:
        log.error("database_unavailable", error=type(exc.orig).__name__)
        return problem(503, "service_unavailable", "The database cannot be reached. Try again in a moment.")


def unexpected(exc: Exception) -> JSONResponse:
    """Called by the outermost middleware, where the request id is still known."""
    log.error("unhandled_exception", exc_info=exc)
    return problem(500, "internal_error", "Something went wrong. Quote the request id to support.")
