"""API entry point: `uvicorn app.main:create_app --factory`."""

from fastapi import APIRouter, FastAPI
from fastapi.routing import APIRoute

import app.models  # noqa: F401  (registers every table)
from app import __version__
from app.core.config import get_settings
from app.core.errors import install_error_handlers
from app.core.logging import configure_logging
from app.core.middleware import CsrfMiddleware, RequestContextMiddleware
from app.modules.access.api import router as access_router
from app.modules.assessment.api import router as assessment_router
from app.modules.audit.api import router as audit_router
from app.modules.changes.api import router as changes_router
from app.modules.dashboard.api import router as dashboard_router
from app.modules.firewalls.api import router as firewalls_router
from app.modules.identity.api import auth_router
from app.modules.identity.api import router as identity_router
from app.modules.integrations.api import router as integrations_router
from app.modules.jobs.api import router as jobs_router
from app.modules.network.api import router as network_router
from app.modules.notifications.api import router as notifications_router
from app.modules.policies.api import router as policies_router
from app.modules.search.api import router as search_router
from app.modules.settings.api import router as settings_router
from app.modules.system.api import health_router
from app.modules.system.api import router as system_router
from app.modules.tickets.api import router as tickets_router
from app.modules.validation.api import router as validation_router

V1_ROUTERS: tuple[APIRouter, ...] = (
    auth_router, identity_router, dashboard_router, search_router, notifications_router, firewalls_router,
    policies_router, assessment_router, access_router, changes_router, tickets_router, network_router,
    validation_router, integrations_router, jobs_router,
    audit_router, settings_router, system_router,
)  # fmt: skip


def _operation_id(route: APIRoute) -> str:
    return f"{route.tags[0] if route.tags else 'api'}-{route.name}".lower().replace(" ", "-")


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_format)
    docs = not settings.is_production
    api = FastAPI(
        title="Enterprise Network Security Hub",
        version=__version__,
        openapi_url="/api/v1/openapi.json" if docs else None,
        docs_url="/api/v1/docs" if docs else None,
        redoc_url=None,
        generate_unique_id_function=_operation_id,
    )
    install_error_handlers(api)
    # Added last runs first: the request id exists before anything can fail.
    api.add_middleware(CsrfMiddleware)
    api.add_middleware(RequestContextMiddleware)
    api.include_router(health_router)
    for router in V1_ROUTERS:
        api.include_router(router, prefix="/api/v1")
    return api
