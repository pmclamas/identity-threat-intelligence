
"""Read-only REST endpoints for MITRE ATT&CK techniques."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query

from identity_threat_intelligence.analytics.service import (
    AnalyticsService,
)
from identity_threat_intelligence.api.routers.analytics import (
    get_analytics_service,
)
from identity_threat_intelligence.api.schemas.analytics import (
    TechniqueActorItem,
    TechniqueCooccurrenceResponse,
    TopCooccurrenceItem,
)


router = APIRouter(
    prefix="/api/v1/techniques",
    tags=["ATT&CK Techniques"],
)


@router.get(
    "/cooccurrence",
    response_model=TechniqueCooccurrenceResponse,
    summary="Calculate co-occurrence between two ATT&CK techniques",
    responses={
        404: {
            "description": "Unknown or unassociated ATT&CK technique",
        },
        503: {
            "description": "Analytics database unavailable",
        },
    },
)
def get_technique_cooccurrence(
    technique_a: Annotated[
        str,
        Query(
            min_length=1,
            pattern=r"^\S+$",
            description="First MITRE ATT&CK technique identifier.",
        ),
    ],
    technique_b: Annotated[
        str,
        Query(
            min_length=1,
            pattern=r"^\S+$",
            description="Second MITRE ATT&CK technique identifier.",
        ),
    ],
    service: Annotated[
        AnalyticsService,
        Depends(get_analytics_service),
    ],
) -> TechniqueCooccurrenceResponse:
    """Calculate documented actor co-occurrence for two techniques."""

    if technique_a == technique_b:
        raise HTTPException(
            status_code=422,
            detail="Co-occurrence requires two different techniques.",
        )

    try:
        result = service.get_technique_cooccurrence(
            technique_a,
            technique_b,
        )
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail="Analytics database unavailable",
        ) from exc
    except ValueError as exc:
        if str(exc).startswith(
            "Unknown or unassociated technique:"
        ):
            raise HTTPException(
                status_code=404,
                detail="Unknown or unassociated ATT&CK technique",
            ) from exc
        raise HTTPException(
            status_code=422,
            detail="Invalid technique comparison",
        ) from exc

    return TechniqueCooccurrenceResponse.model_validate(
        result
    )


@router.get(
    "/top-cooccurrences",
    response_model=list[TopCooccurrenceItem],
    summary="Get top co-occurring ATT&CK technique pairs",
    responses={
        503: {
            "description": "Analytics database unavailable",
        },
    },
)
def get_top_cooccurrences(
    service: Annotated[
        AnalyticsService,
        Depends(get_analytics_service),
    ],
    limit: Annotated[
        int,
        Query(
            ge=1,
            description="Maximum number of technique pairs.",
        ),
    ] = 10,
    min_shared: Annotated[
        int,
        Query(
            ge=1,
            description="Minimum number of shared threat actors.",
        ),
    ] = 2,
    hierarchy_mode: Annotated[
        Literal[
            "all",
            "exclude_parent_child",
            "different_families",
        ],
        Query(
            description="Hierarchy filtering mode for technique pairs.",
        ),
    ] = "different_families",
) -> list[TopCooccurrenceItem]:
    """Rank technique pairs by documented actor co-occurrence."""

    try:
        pairs = service.get_top_cooccurrences(
            limit=limit,
            min_shared=min_shared,
            hierarchy_mode=hierarchy_mode,
        )
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail="Analytics database unavailable",
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail="Invalid co-occurrence parameters",
        ) from exc

    return [
        TopCooccurrenceItem.model_validate(pair)
        for pair in pairs
    ]


@router.get(
    "/{technique_id}/actors",
    response_model=list[TechniqueActorItem],
    summary="Get threat actors associated with an ATT&CK technique",
    responses={
        503: {
            "description": "Analytics database unavailable",
        },
    },
)
def get_actors_by_technique(
    technique_id: Annotated[
        str,
        Path(
            min_length=1,
            pattern=r"^\S+$",
            description="MITRE ATT&CK technique identifier.",
        ),
    ],
    service: Annotated[
        AnalyticsService,
        Depends(get_analytics_service),
    ],
) -> list[TechniqueActorItem]:
    """Return threat actors documented as using a technique."""

    try:
        actors = service.get_actors_by_technique(
            technique_id
        )
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail="Analytics database unavailable",
        ) from exc

    return [
        TechniqueActorItem.model_validate(actor)
        for actor in actors
    ]
