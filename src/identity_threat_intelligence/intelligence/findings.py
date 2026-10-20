"""Generate structured intelligence findings from analytics."""

import json

from identity_threat_intelligence.analytics.service import (
    AnalyticsService,
)

from identity_threat_intelligence.intelligence.models import (
    IntelligenceFinding,
)


def generate_cooccurrence_findings(
    limit: int = 10,
    min_shared: int = 2,
) -> list[IntelligenceFinding]:
    """Generate findings from cross-family technique co-occurrence."""

    service = AnalyticsService()

    pairs = service.get_top_cooccurrences(
        limit=limit,
        min_shared=min_shared,
        hierarchy_mode="different_families",
    )

    findings = []

    for pair in pairs:

        technique_a = pair["technique_a"]
        technique_b = pair["technique_b"]

        shared_count = pair["shared_actor_count"]
        shared_actors = pair["shared_actors"]

        finding = IntelligenceFinding(
            finding_id=(
                f"COOC-{technique_a}-{technique_b}"
            ),
            finding_type="technique_cooccurrence",
            title=(
                f"Documented association overlap: "
                f"{technique_a} and {technique_b}"
            ),
            summary=(
                f"{shared_count} adversary groups have "
                f"documented ATT&CK associations with "
                f"both {technique_a} and {technique_b}."
            ),
            analytical_context=(
                "This finding identifies overlapping "
                "group-technique associations across "
                "different ATT&CK technique families. "
                "The result can support further "
                "investigation of identity-related "
                "adversary behaviors."
            ),
            techniques=[
                technique_a,
                technique_b,
            ],
            actors=shared_actors,
            metrics={
                "shared_actor_count": shared_count,
                "support": pair["support"],
                "jaccard_similarity": (
                    pair["jaccard_similarity"]
                ),
                "hierarchy": pair["hierarchy"],
            },
            evidence=[
                {
                    "source": "MITRE ATT&CK Enterprise",
                    "evidence_type": (
                        "documented_group_technique_association"
                    ),
                    "actor_ids": shared_actors,
                    "technique_ids": [
                        technique_a,
                        technique_b,
                    ],
                }
            ],
            limitations=[
                (
                    "The association does not establish "
                    "use of both techniques in the same incident."
                ),
                (
                    "The association does not establish "
                    "temporal ordering or causality."
                ),
                (
                    "ATT&CK documentation coverage varies "
                    "between adversary groups."
                ),
            ],
            recommended_actions=[
                (
                    "Review the ATT&CK documentation "
                    "for the identified techniques."
                ),
                (
                    "Investigate the underlying "
                    "group-technique relationship evidence."
                ),
                (
                    "Assess whether relevant detection "
                    "and monitoring capabilities exist."
                ),
            ],
        )

        findings.append(finding)

    return findings


def main() -> None:
    """Display generated intelligence findings."""

    findings = generate_cooccurrence_findings()

    print(
        json.dumps(
            [finding.to_dict() for finding in findings],
            indent=2,
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
