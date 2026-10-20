"""Generate intelligence findings from adversary behavioral similarity."""

import json

from identity_threat_intelligence.analytics.service import (
    AnalyticsService,
)

from identity_threat_intelligence.intelligence.models import (
    IntelligenceFinding,
)


def generate_similarity_findings(
    limit: int = 10,
    min_shared: int = 2,
) -> list[IntelligenceFinding]:
    """Generate findings from documented actor-technique overlap."""

    service = AnalyticsService()

    pairs = service.get_similar_actor_pairs(
        limit=limit,
        min_shared=min_shared,
    )

    findings = []

    for pair in pairs:

        actor_a = pair["actor_a"]
        actor_b = pair["actor_b"]

        shared_count = pair["shared_techniques_count"]
        shared_techniques = pair["shared_techniques"]
        similarity_score = pair["similarity_score"]

        # Normalize actor ordering for deterministic identifiers.
        normalized_actors = sorted([actor_a, actor_b])

        finding_id = (
            f"SIM-{normalized_actors[0]}-"
            f"{normalized_actors[1]}"
        )

        finding = IntelligenceFinding(
            finding_id=finding_id,
            finding_type="actor_similarity",
            title=(
                f"Documented behavioral overlap: "
                f"{actor_a} and {actor_b}"
            ),
            summary=(
                f"Adversary groups {actor_a} and {actor_b} "
                f"share {shared_count} ATT&CK technique "
                f"entries in the analyzed dataset, "
                f"with a Jaccard similarity of "
                f"{similarity_score:.4f}."
            ),
            analytical_context=(
                "This finding identifies overlap between "
                "the documented ATT&CK technique sets "
                "associated with two adversary groups. "
                "Similarity is calculated using the "
                "Jaccard coefficient. "
                "Parent techniques and subtechniques "
                "may both appear in the comparison, "
                "so the number of shared entries does "
                "not necessarily represent independent "
                "behavioral capabilities."
            ),
            techniques=shared_techniques,
            actors=normalized_actors,
            metrics={
                "shared_techniques_count": shared_count,
                "jaccard_similarity": similarity_score,
            },
            evidence=[
                {
                    "source": "MITRE ATT&CK Enterprise",
                    "evidence_type": (
                        "documented_actor_technique_overlap"
                    ),
                    "actor_ids": normalized_actors,
                    "technique_ids": shared_techniques,
                }
            ],
            limitations=[
                (
                    "Similarity reflects only the selected "
                    "ATT&CK techniques in the analyzed dataset."
                ),
                (
                    "Behavioral similarity does not establish "
                    "collaboration, shared attribution, "
                    "or operational relationships."
                ),
                (
                    "Parent techniques and subtechniques "
                    "may contribute overlapping information "
                    "to the similarity calculation."
                ),
                (
                    "ATT&CK documentation coverage varies "
                    "between adversary groups."
                ),
            ],
            recommended_actions=[
                (
                    "Review the ATT&CK documentation "
                    "for both adversary groups."
                ),
                (
                    "Investigate the shared techniques "
                    "and their underlying evidence."
                ),
                (
                    "Assess whether the shared behaviors "
                    "are relevant to the organization's "
                    "threat model."
                ),
            ],
        )

        findings.append(finding)

    return findings


def main() -> None:
    """Display generated actor similarity findings."""

    findings = generate_similarity_findings()

    print(
        json.dumps(
            [finding.to_dict() for finding in findings],
            indent=2,
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
