
"""Read-only REST endpoints for CTI analytics."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query

from identity_threat_intelligence.analytics.service import (
    AnalyticsService,
)
from identity_threat_intelligence.api.schemas.analytics import (
    AnalyticsOverviewResponse,
    TopTechnique,
)
from tests.test_provenance_validation import report


router = APIRouter(
    prefix="/api/v1/analytics",
    tags=["Analytics"],
)


def get_analytics_service() -> AnalyticsService:
    """Provide the analytics service for HTTP requests."""

    return AnalyticsService()


@router.get(
    "/overview",
    response_model=AnalyticsOverviewResponse,
    summary="Get identity threat intelligence overview",
    responses={
        503: {
            "description": "Analytics database unavailable",
            "content": {
                "application/json": {
                    "example": {
                        "detail": "Analytics database unavailable"
                    }
                }
            },
        }
    },
)

def get_analytics_overview(
    service: Annotated[
        AnalyticsService,
        Depends(get_analytics_service),
    ],
) -> AnalyticsOverviewResponse:
    """Return the consolidated identity CTI analytics overview."""

    try:
        report = service.get_overview()
    except FileNotFoundError as exc:
        raise HTTPException(
        status_code=503,
        detail="Analytics database unavailable",
    ) from exc

    return AnalyticsOverviewResponse.model_validate(report)


@router.get(
    "/top-techniques",
    response_model=list[TopTechnique],
    summary="Get top identity-related ATT&CK techniques",
    responses={
        503: {
            "description": "Analytics database unavailable",
            "content": {
                "application/json": {
                    "example": {
                        "detail": "Analytics database unavailable"
                    }
                }
            },
        }
    },
)
def get_top_techniques(
    service: Annotated[
        AnalyticsService,
        Depends(get_analytics_service),
    ],
    limit: Annotated[
        int,
        Query(
            ge=1,
            description="Maximum number of techniques to return.",
        ),
    ] = 10,
) -> list[TopTechnique]:
    """Return techniques ranked by documented actor associations."""

    try:
        techniques = service.get_top_techniques(limit=limit)
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail="Analytics database unavailable",
        ) from exc

    return [
        TopTechnique.model_validate(technique)
        for technique in techniques
    ]
