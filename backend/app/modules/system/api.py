from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel

from app import __version__
from app.modules.identity.dependencies import Config, require
from app.modules.identity.domain import Principal
from app.modules.system.health import Check, full_status, readiness

health_router = APIRouter(prefix="/health", tags=["Health"])
router = APIRouter(prefix="/system", tags=["System"])


class Live(BaseModel):
    status: Literal["ok"] = "ok"


class Ready(BaseModel):
    status: Literal["ok", "degraded"]
    checks: dict[str, bool]


class SystemStatus(BaseModel):
    version: str
    environment: str
    sign_in_provider: str
    checks: list[Check]


@health_router.get("/live", summary="The process is running")
def live() -> Live:
    return Live()


@health_router.get("/ready", summary="The service can do its work")
def ready(response: Response) -> Ready:
    # No reasons here: this endpoint needs no sign-in.
    checks = {c.name: c.ok for c in readiness()}
    ok = all(checks.values())
    response.status_code = 200 if ok else 503
    return Ready(status="ok" if ok else "degraded", checks=checks)


@router.get("/status", summary="Detailed platform status")
def status(settings: Config, _: Annotated[Principal, Depends(require("settings:view"))]) -> SystemStatus:
    return SystemStatus(
        version=__version__,
        environment=settings.environment,
        sign_in_provider=settings.oidc_provider,
        checks=full_status(),
    )
