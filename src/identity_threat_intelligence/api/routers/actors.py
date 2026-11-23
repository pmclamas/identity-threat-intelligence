# response_model garante que a resposta da API esteja de acordo com o esquema definido, permitindo validação automática e documentação clara.
# Depends(get_analytics_service) injeta a dependência do serviço de análise, facilitando o teste e a manutenção, sem aceder diretamente à implementação do serviço.
# Path(pattern=r"^\S+$") valida o parâmetro de caminho 'actor_id' para garantir que não contenha espaços em branco, prevenindo erros de formatação e melhorando a robustez da API.
# 404 distingue entre "actor not found" e "database unavailable", fornecendo mensagens de erro claras e específicas para diferentes falhas, melhorando a experiência do usuário e a depuração.
# 503 trata a indisponibilidade da base de dados sem expor caminhos internos ou detalhes de implementação.

"""Read-only REST endpoints for threat actor profiles."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Query

from identity_threat_intelligence.analytics.service import (
    AnalyticsService,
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
def get_similar_actor_pairs(
    service: Annotated[
        AnalyticsService,
        Depends(get_analytics_service),
    ],
    limit: Annotated[
        int,
        Query(
            ge=1,
            description="Maximum number of actor pairs to return.",
        ),
    ] = 10,
    min_shared: Annotated[
        int,
        Query(
            ge=1,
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
        raise HTTPException(
            status_code=503,
            detail="Analytics database unavailable",
        ) from exc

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
            "description": "Threat actor not found",
        },
        503: {
            "description": "Analytics database unavailable",
        },
    },
)
def get_actor_similarity(
    actor_a: Annotated[
        str,
        Query(
            min_length=1,
            pattern=r"^\S+$",
            description="First MITRE ATT&CK threat actor identifier.",
        ),
    ],
    actor_b: Annotated[
        str,
        Query(
            min_length=1,
            pattern=r"^\S+$",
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
        raise HTTPException(
            status_code=503,
            detail="Analytics database unavailable",
        ) from exc
    except ValueError as exc:
        if str(exc).startswith("Unknown actor: "):
            raise HTTPException(
                status_code=404,
                detail="Threat actor not found",
            ) from exc

        raise HTTPException(
            status_code=422,
            detail="Invalid threat actor identifier",
        ) from exc

    return ActorSimilarityResponse.model_validate(result)


@router.get(
    "/shared-techniques",
    response_model=list[SharedTechniqueItem],
    summary="Get techniques shared by two threat actors",
    responses={
        503: {
            "description": "Analytics database unavailable",
        },
    },
)
def get_shared_techniques(
    actor_a: Annotated[
        str,
        Query(
            min_length=1,
            pattern=r"^\S+$",
            description="First MITRE ATT&CK threat actor identifier.",
        ),
    ],
    actor_b: Annotated[
        str,
        Query(
            min_length=1,
            pattern=r"^\S+$",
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
        raise HTTPException(
            status_code=503,
            detail="Analytics database unavailable",
        ) from exc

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
            "description": "Threat actor not found",
        },
        503: {
            "description": "Analytics database unavailable",
        },
    },
)
def get_actor_profile(
    actor_id: Annotated[
        str,
        Path(
            min_length=1,
            pattern=r"^\S+$",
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
        raise HTTPException(
            status_code=503,
            detail="Analytics database unavailable",
        ) from exc

    if profile is None:
        raise HTTPException(
            status_code=404,
            detail="Threat actor not found",
        )

    return ThreatActorProfileResponse.model_validate(profile)
