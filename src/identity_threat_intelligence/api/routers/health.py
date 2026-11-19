
"""Application health endpoint."""

from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel


router = APIRouter(tags=["Health"])


class HealthResponse(BaseModel):
    """Response schema for application health."""

    status: Literal["ok"]
    service: str


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Check API health",
)
def get_health() -> HealthResponse:
    """Confirm that the HTTP application is operational."""

    return HealthResponse(
        status="ok",
        service="identity-threat-intelligence-api",
    )