
"""Read-only REST endpoints for CTI analytics."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Query

from identity_threat_intelligence.api.errors import (
    DATABASE_UNAVAILABLE,
    DATA_SOURCE_UNAVAILABLE,
    database_unavailable,
    data_source_unavailable,
)

from identity_threat_intelligence.analytics.service import (
    AnalyticsService,
    MAX_QUERY_LIMIT,
)
from identity_threat_intelligence.api.schemas.analytics import (
    AnalyticsOverviewResponse,
    CategoryDistributionItem,
    IdentityCategoriesResponse,
    TopTechnique,
    TopThreatActor,
    SharedTechniqueReportResponse,
    CategoryTechniquesResponse,
)
from identity_threat_intelligence.analytics.identity_categories import (
    UnknownIdentityCategoryError,
)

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
            "description": DATABASE_UNAVAILABLE,
            "content": {
                "application/json": {
                    "example": {
                        "detail": DATABASE_UNAVAILABLE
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
        raise database_unavailable() from exc

    return AnalyticsOverviewResponse.model_validate(report)


@router.get(
    "/top-techniques",
    response_model=list[TopTechnique],
    summary="Get top identity-related ATT&CK techniques",
    responses={
        503: {
            "description": DATABASE_UNAVAILABLE,
            "content": {
                "application/json": {
                    "example": {
                        "detail": DATABASE_UNAVAILABLE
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
            le=MAX_QUERY_LIMIT,
            description="Maximum number of techniques to return.",
        ),
    ] = 10,
) -> list[TopTechnique]:
    """Return techniques ranked by documented actor associations."""

    try:
        techniques = service.get_top_techniques(limit=limit)
    except FileNotFoundError as exc:
        raise database_unavailable() from exc

    return [
        TopTechnique.model_validate(technique)
        for technique in techniques
    ]


@router.get(
    "/top-actors",
    response_model=list[TopThreatActor],
    summary="Get top identity-related threat actors",
    responses={
        503: {
            "description": DATABASE_UNAVAILABLE,
            "content": {
                "application/json": {
                    "example": {
                        "detail": DATABASE_UNAVAILABLE
                    }
                }
            },
        }
    },
)
def get_top_actors(
    service: Annotated[
        AnalyticsService,
        Depends(get_analytics_service),
    ],
    limit: Annotated[
        int,
        Query(
            ge=1,
            le=MAX_QUERY_LIMIT,
            description="Maximum number of threat actors to return.",
        ),
    ] = 10,
) -> list[TopThreatActor]:
    """Return threat actors ranked by documented identity techniques."""

    try:
        actors = service.get_top_actors(limit=limit)
    except FileNotFoundError as exc:
        raise database_unavailable() from exc

    return [
        TopThreatActor.model_validate(actor)
        for actor in actors
    ]


@router.get(
    "/identity-categories",
    response_model=IdentityCategoriesResponse,
    summary="Get identity attack categories report",
    responses={
        503: {
            "description": DATA_SOURCE_UNAVAILABLE,
        },
    },
)
def get_identity_categories(
    service: Annotated[
        AnalyticsService,
        Depends(get_analytics_service),
    ],
) -> IdentityCategoriesResponse:
    """Return taxonomy, coverage, distribution, and limitations."""

    try:
        report = service.get_identity_categories()
    except FileNotFoundError as exc:
        raise data_source_unavailable() from exc

    return IdentityCategoriesResponse.model_validate(report)


@router.get(
    "/category-distribution",
    response_model=list[CategoryDistributionItem],
    summary="Get identity attack category distribution",
    responses={
        503: {
            "description": DATA_SOURCE_UNAVAILABLE,
        },
    },
)
def get_category_distribution(
    service: Annotated[
        AnalyticsService,
        Depends(get_analytics_service),
    ],
) -> list[CategoryDistributionItem]:
    """Return technique and actor coverage for each identity category."""

    try:
        distribution = service.get_category_distribution()
    except FileNotFoundError as exc:
        raise data_source_unavailable() from exc

    return [
        CategoryDistributionItem.model_validate(category)
        for category in distribution
    ]

@router.get(
    "/identity-categories/{category_id}/techniques",
    response_model=CategoryTechniquesResponse,
    summary="Get ATT&CK techniques mapped to an identity category",
    responses={
        404: {
            "description": "Identity category not found.",
        },
        503: {
            "description": DATA_SOURCE_UNAVAILABLE,
        },
    },
)
def get_identity_category_techniques(
    service: Annotated[
        AnalyticsService,
        Depends(get_analytics_service),
    ],
    category_id: Annotated[
        str,
        Path(
            min_length=1,
            max_length=64,
            pattern=r"^[A-Z][A-Z0-9_]*$",
            description="Project-defined identity category identifier.",
            examples=["ACCOUNT_ABUSE"],
        ),
    ],
) -> CategoryTechniquesResponse:
    """Return detailed ATT&CK mappings for one identity category."""

    try:
        result = service.get_category_techniques(category_id)

    except UnknownIdentityCategoryError as exc:
        raise HTTPException(
            status_code=404,
            detail="Identity category not found.",
        ) from exc

    except FileNotFoundError as exc:
        raise data_source_unavailable() from exc

    return CategoryTechniquesResponse.model_validate(result)


@router.get(
    "/shared-techniques",
    response_model=SharedTechniqueReportResponse,
    summary="Get consolidated shared identity techniques report",
    responses={
        503: {
            "description": DATABASE_UNAVAILABLE,
        },
    },
)
def get_shared_technique_report(
    service: Annotated[
        AnalyticsService,
        Depends(get_analytics_service),
    ],
) -> SharedTechniqueReportResponse:
    """Return the consolidated shared-technique analytics report."""

    try:
        report = service.get_shared_technique_report()
    except FileNotFoundError as exc:
        raise database_unavailable() from exc

    return SharedTechniqueReportResponse.model_validate(
        report
    )
