
"""Response schemas for CTI analytics endpoints."""

from pydantic import BaseModel, ConfigDict, Field


class AnalyticsResponseModel(BaseModel):
    """Base configuration for analytics response schemas."""

    model_config = ConfigDict(extra="forbid")


class OverviewMetrics(AnalyticsResponseModel):
    """Dataset coverage and relationship metrics."""

    total_techniques: int = Field(ge=0)
    total_threat_actors: int = Field(ge=0)
    total_relationships: int = Field(ge=0)
    distinct_actor_technique_pairs: int = Field(ge=0)
    techniques_with_actors: int = Field(ge=0)
    actors_with_techniques: int = Field(ge=0)
    technique_coverage_percent: float = Field(ge=0, le=100)
    actor_coverage_percent: float = Field(ge=0, le=100)
    average_techniques_per_actor: float = Field(ge=0)


class TopTechnique(AnalyticsResponseModel):
    """Identity-related ATT&CK technique ranking entry."""

    attack_id: str
    name: str
    actor_count: int = Field(ge=0)


class TopThreatActor(AnalyticsResponseModel):
    """Threat actor ranking entry."""

    attack_id: str
    name: str
    technique_count: int = Field(ge=0)


class OverviewMethodology(AnalyticsResponseModel):
    """Methodological explanation of analytics rankings."""

    technique_ranking: str
    actor_ranking: str


class AnalyticsOverviewResponse(AnalyticsResponseModel):
    """Complete response for the analytics overview endpoint."""

    project: str
    data_source: str
    metrics: OverviewMetrics
    top_techniques: list[TopTechnique]
    top_threat_actors: list[TopThreatActor]
    methodology: OverviewMethodology
    limitations: list[str]


class ActorTechnique(AnalyticsResponseModel):
    """ATT&CK technique associated with a threat actor."""

    attack_id: str
    name: str
    tactics: str


class ThreatActorProfileResponse(AnalyticsResponseModel):
    """Detailed identity-focused profile of a threat actor."""

    attack_id: str
    name: str
    description: str
    aliases: list[str]
    source: str
    techniques: list[ActorTechnique]
    technique_count: int = Field(ge=0)


class ActorSimilarityResponse(AnalyticsResponseModel):
    """Similarity between two ATT&CK threat actors."""

    actor_a: str
    actor_b: str

    techniques_actor_a: int = Field(ge=0)
    techniques_actor_b: int = Field(ge=0)

    shared_techniques_count: int = Field(ge=0)
    union_techniques_count: int = Field(ge=0)

    shared_techniques: list[str]

    similarity_score: float = Field(ge=0, le=1)


class SimilarActorPair(AnalyticsResponseModel):
    """Ranked similarity result for a pair of ATT&CK threat actors."""

    actor_a: str
    actor_b: str

    shared_techniques_count: int = Field(ge=0)
    shared_techniques: list[str]

    similarity_score: float = Field(ge=0, le=1)


class CategoryCoverage(AnalyticsResponseModel):
    """Coverage and integrity of identity category mappings."""

    total_techniques: int = Field(ge=0)
    classified_techniques: int = Field(ge=0)
    total_mappings: int = Field(ge=0)

    missing_techniques: list[str]
    unknown_techniques: list[str]

    valid: bool


class CategoryDistributionItem(AnalyticsResponseModel):
    """Technique and threat actor coverage within one category."""

    category_id: str
    category_name: str

    technique_count: int = Field(ge=0)
    actor_count: int = Field(ge=0)


class IdentityCategoriesResponse(AnalyticsResponseModel):
    """Complete identity attack category analytics report."""

    analysis: str
    taxonomy: str

    coverage: CategoryCoverage
    categories: list[CategoryDistributionItem]
    limitations: list[str]
