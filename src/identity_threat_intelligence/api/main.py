
"""FastAPI application for Identity Threat Intelligence."""

from fastapi import FastAPI

from identity_threat_intelligence.api.config import (
    APISettings,
    load_api_settings,
)
from identity_threat_intelligence.api.routers.health import (
    router as health_router,
)
from identity_threat_intelligence.api.routers.analytics import (
    router as analytics_router,
)
from identity_threat_intelligence.api.routers.actors import (
    router as actors_router,
)
from identity_threat_intelligence.api.routers.techniques import (
    router as techniques_router,
)
from identity_threat_intelligence.api.logging_config import (
    configure_api_logging,
)


def create_app(
    settings: APISettings | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application."""

    if settings is None:
        settings = load_api_settings()

    logger = configure_api_logging(settings.log_level)

    application = FastAPI(
        title="Identity Threat Intelligence API",
        description=(
            "REST API for identity-focused Cyber Threat "
            "Intelligence analytics and reporting."
        ),
        version="0.1.0",
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url="/redoc" if settings.docs_enabled else None,
        openapi_url=(
            "/openapi.json"
            if settings.docs_enabled
            else None
        ),
    )

    application.state.api_settings = settings

    application.include_router(health_router)
    application.include_router(analytics_router)
    application.include_router(actors_router)
    application.include_router(techniques_router)

    logger.debug(
        "FastAPI application configured (docs_enabled=%s)",
        settings.docs_enabled,
)

    return application

app = create_app()