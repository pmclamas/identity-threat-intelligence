
"""Read-only REST endpoints for CTI analytics."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query

from identity_threat_intelligence.analytics.service import (
    AnalyticsService,
)
from identity_threat_intelligence.api.schemas.analytics import (
    AnalyticsOverviewResponse,
    CategoryDistributionItem,
    IdentityCategoriesResponse,
    TopTechnique,
    TopThreatActor,
    SharedTechniqueReportResponse,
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


@router.get(
    "/top-actors",
    response_model=list[TopThreatActor],
    summary="Get top identity-related threat actors",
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
def get_top_actors(
    service: Annotated[
        AnalyticsService,
        Depends(get_analytics_service),
    ],
    limit: Annotated[
        int,
        Query(
            ge=1,
            description="Maximum number of threat actors to return.",
        ),
    ] = 10,
) -> list[TopThreatActor]:
    """Return threat actors ranked by documented identity techniques."""

    try:
        actors = service.get_top_actors(limit=limit)
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail="Analytics database unavailable",
        ) from exc

    return [
        TopThreatActor.model_validate(actor)
        for actor in actors
    ]

# Este endpoint devolve o relatório de categorias de ataque de identidade, incluindo taxonomia, cobertura, distribuição e limitações.
# Mensagem de erro 503 é genérica porque depende tanto da SQLite quanto do Neo4j, e não queremos expor detalhes de implementação.
# A mensagem de erro genérica é suficiente para indicar que o serviço está indisponível.
@router.get(
    "/identity-categories",
    response_model=IdentityCategoriesResponse,
    summary="Get identity attack categories report",
    responses={
        503: {
            "description": "Analytics database unavailable",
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
        raise HTTPException(
            status_code=503,
            detail="Analytics data source unavailable",
        ) from exc

    return IdentityCategoriesResponse.model_validate(report)

# Para ambos os endpoints tratamos o FileNotFoundError de forma genérica, sem expor detalhes de implementação.
# Erros de integridade da taxonomia, como categorias duplicadas ou mapeamentos desconhecidos, não são convertidos indiscriminadamente em 503.
# Erros de integridade da taxonomia são tratados como erros de implementação, pois indicam que a taxonomia não está em conformidade com o modelo esperado.
@router.get(
    "/category-distribution",
    response_model=list[CategoryDistributionItem],
    summary="Get identity attack category distribution",
    responses={
        503: {
            "description": "Analytics database unavailable",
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
        raise HTTPException(
            status_code=503,
            detail="Analytics data source unavailable",
        ) from exc

    return [
        CategoryDistributionItem.model_validate(category)
        for category in distribution
    ]


@router.get(
    "/shared-techniques",
    response_model=SharedTechniqueReportResponse,
    summary="Get consolidated shared identity techniques report",
    responses={
        503: {
            "description": "Analytics database unavailable",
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
        raise HTTPException(
            status_code=503,
            detail="Analytics database unavailable",
        ) from exc

    return SharedTechniqueReportResponse.model_validate(
        report
    )
