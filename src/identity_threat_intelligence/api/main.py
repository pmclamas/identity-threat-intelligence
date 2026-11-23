
"""FastAPI application for Identity Threat Intelligence."""

from fastapi import FastAPI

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


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""

    application = FastAPI(
        title="Identity Threat Intelligence API",
        description=(
            "REST API for identity-focused Cyber Threat "
            "Intelligence analytics and reporting."
        ),
        version="0.1.0",
    )

    application.include_router(health_router)
    application.include_router(analytics_router)
    application.include_router(actors_router)
    application.include_router(techniques_router)
    return application


app = create_app()