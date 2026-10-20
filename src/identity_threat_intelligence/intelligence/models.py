"""Structured data models for intelligence findings."""

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class IntelligenceFinding:
    """Represent an evidence-based intelligence observation."""

    finding_id: str
    finding_type: str
    title: str
    summary: str
    analytical_context: str

    techniques: list[str] = field(default_factory=list)
    actors: list[str] = field(default_factory=list)

    metrics: dict[str, Any] = field(default_factory=dict)
    evidence: list[dict[str, Any]] = field(
        default_factory=list
    )

    limitations: list[str] = field(default_factory=list)
    recommended_actions: list[str] = field(
        default_factory=list
    )

    def to_dict(self) -> dict:
        """Convert the finding into a serializable dictionary."""

        return asdict(self)
