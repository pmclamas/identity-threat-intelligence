
"""Read-only REST endpoints for threat actor profiles."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Query

from identity_threat_intelligence.analytics.service import (
    AnalyticsService,
    MAX_QUERY_LIMIT,
)
from identity_threat_intelligence.api.routers.analytics import (
    get_analytics_service,
)
from identity_threat_intelligence.api.schemas.analytics import (
    ActorSimilarityResponse,
    SharedTechniqueItem,
    SimilarActorPair,
    ThreatActorProfileResponse,
)
from identity_threat_intelligence.api.errors import (
    ACTOR_NOT_FOUND,
    DATABASE_UNAVAILABLE,
    INVALID_ACTOR_IDENTIFIER,
    database_unavailable,
)
from identity_threat_intelligence.api.validators import (
    ACTOR_ID_MAX_LENGTH,
    ACTOR_ID_PATTERN,
)


router = APIRouter(
    prefix="/api/v1/actors",
    tags=["Threat Actors"],
)


@router.get(
    "/similar-pairs",
    response_model=list[SimilarActorPair],
    summary="Get the most similar threat actor pairs",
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
def get_similar_actor_pairs(
    service: Annotated[
        AnalyticsService,
        Depends(get_analytics_service),
    ],
    limit: Annotated[
        int,
        Query(
            ge=1,
            le=MAX_QUERY_LIMIT,
            description="Maximum number of actor pairs to return.",
        ),
    ] = 10,
    min_shared: Annotated[
        int,
        Query(
            ge=1,
            le=MAX_QUERY_LIMIT,
            description="Minimum number of shared identity techniques.",
        ),
    ] = 2,
) -> list[SimilarActorPair]:
    """Rank pairs by similarity of documented identity techniques."""

    try:
        pairs = service.get_similar_actor_pairs(
            limit=limit,
            min_shared=min_shared,
        )
    except FileNotFoundError as exc:
        raise database_unavailable() from exc

    return [
        SimilarActorPair.model_validate(pair)
        for pair in pairs
    ]


@router.get(
    "/similarity",
    response_model=ActorSimilarityResponse,
    summary="Compare two threat actors by ATT&CK techniques",
    responses={
        404: {
            "description": ACTOR_NOT_FOUND,
        },
        503: {
            "description": DATABASE_UNAVAILABLE,
        },
    },
)
def get_actor_similarity(
    actor_a: Annotated[
        str,
        Query(
            min_length=ACTOR_ID_MAX_LENGTH,
            max_length=ACTOR_ID_MAX_LENGTH,
            pattern=ACTOR_ID_PATTERN,
            description="First MITRE ATT&CK threat actor identifier.",
        ),
    ],
    actor_b: Annotated[
        str,
        Query(
            min_length=ACTOR_ID_MAX_LENGTH,
            max_length=ACTOR_ID_MAX_LENGTH,
            pattern=ACTOR_ID_PATTERN,
            description="Second MITRE ATT&CK threat actor identifier.",
        ),
    ],
    service: Annotated[
        AnalyticsService,
        Depends(get_analytics_service),
    ],
) -> ActorSimilarityResponse:
    """Compare documented identity techniques of two threat actors."""

    try:
        result = service.get_actor_similarity(actor_a, actor_b)
    except FileNotFoundError as exc:
        raise database_unavailable() from exc
    except ValueError as exc:
        if str(exc).startswith("Unknown actor: "):
            raise HTTPException(
                status_code=404,
                detail=ACTOR_NOT_FOUND,
            ) from exc

        raise HTTPException(
            status_code=422,
            detail=INVALID_ACTOR_IDENTIFIER,
        ) from exc

    return ActorSimilarityResponse.model_validate(result)


@router.get(
    "/shared-techniques",
    response_model=list[SharedTechniqueItem],
    summary="Get techniques shared by two threat actors",
    responses={
        503: {
            "description": DATABASE_UNAVAILABLE,
        },
    },
)
def get_shared_techniques(
    actor_a: Annotated[
        str,
        Query(
            min_length=ACTOR_ID_MAX_LENGTH,
            max_length=ACTOR_ID_MAX_LENGTH,
            pattern=ACTOR_ID_PATTERN,
            description="First MITRE ATT&CK threat actor identifier.",
        ),
    ],
    actor_b: Annotated[
        str,
        Query(
            min_length=ACTOR_ID_MAX_LENGTH,
            max_length=ACTOR_ID_MAX_LENGTH,
            pattern=ACTOR_ID_PATTERN,
            description="Second MITRE ATT&CK threat actor identifier.",
        ),
    ],
    service: Annotated[
        AnalyticsService,
        Depends(get_analytics_service),
    ],
) -> list[SharedTechniqueItem]:
    """Return identity techniques documented for both actors."""

    try:
        techniques = service.get_shared_techniques(
            actor_a,
            actor_b,
        )
    except FileNotFoundError as exc:
        raise database_unavailable() from exc

    return [
        SharedTechniqueItem.model_validate(technique)
        for technique in techniques
    ]


@router.get(
    "/{actor_id}",
    response_model=ThreatActorProfileResponse,
    summary="Get an identity-focused threat actor profile",
    responses={
        404: {
            "description": ACTOR_NOT_FOUND,
        },
        503: {
            "description": DATABASE_UNAVAILABLE,
        },
    },
)
def get_actor_profile(
    actor_id: Annotated[
        str,
        Path(
            min_length=ACTOR_ID_MAX_LENGTH,
            max_length=ACTOR_ID_MAX_LENGTH,
            pattern=ACTOR_ID_PATTERN,
            description="MITRE ATT&CK threat actor identifier.",
            examples=["G0016"],
        ),
    ],
    service: Annotated[
        AnalyticsService,
        Depends(get_analytics_service),
    ],
) -> ThreatActorProfileResponse:
    """Return the identity-focused profile of an ATT&CK group."""

    try:
        profile = service.get_actor_profile(actor_id)
    except FileNotFoundError as exc:
        raise database_unavailable() from exc

    if profile is None:
        raise HTTPException(
            status_code=404,
            detail=ACTOR_NOT_FOUND,
        )

    return ThreatActorProfileResponse.model_validate(profile)
