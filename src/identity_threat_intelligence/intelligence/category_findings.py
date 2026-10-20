"""Generate intelligence findings for identity attack categories."""

import json

from identity_threat_intelligence.analytics.service import (
    AnalyticsService,
)

from identity_threat_intelligence.intelligence.models import (
    IntelligenceFinding,
)


def generate_category_findings() -> list[IntelligenceFinding]:
    """Generate findings from identity attack category analytics."""

    service = AnalyticsService()

    categories = service.get_category_distribution()

    findings = []

    for category in categories:

        category_id = category["category_id"]
        category_name = category["category_name"]

        technique_count = category["technique_count"]
        actor_count = category["actor_count"]

        finding = IntelligenceFinding(
            finding_id=f"CAT-{category_id}",
            finding_type="identity_category",
            title=(
                f"Identity attack category: {category_name}"
            ),
            summary=(
                f"The {category_name} category contains "
                f"{technique_count} mapped ATT&CK techniques "
                f"associated with {actor_count} documented "
                f"adversary groups in the analyzed dataset."
            ),
            analytical_context=(
                "This finding describes the documented "
                "coverage of an identity attack category "
                "within the selected ATT&CK dataset. "
                "It can support prioritization of further "
                "investigation into identity-related "
                "adversary behaviors."
            ),
            techniques=[],
            actors=[],
            metrics={
                "category_id": category_id,
                "technique_count": technique_count,
                "actor_count": actor_count,
            },
            evidence=[
                {
                    "source": "MITRE ATT&CK Enterprise",
                    "evidence_type": (
                        "identity_category_aggregation"
                    ),
                    "category_id": category_id,
                    "category_name": category_name,
                }
            ],
            limitations=[
                (
                    "Category counts reflect documented "
                    "ATT&CK associations and the project's "
                    "custom identity taxonomy."
                ),
                (
                    "Higher counts do not necessarily "
                    "indicate greater attack frequency "
                    "or organizational risk."
                ),
                (
                    "A technique may belong to more "
                    "than one identity attack category."
                ),
            ],
            recommended_actions=[
                (
                    "Review the techniques mapped "
                    "to this identity attack category."
                ),
                (
                    "Assess the relevance of the category "
                    "to the organization's identity environment."
                ),
                (
                    "Evaluate existing detection and "
                    "monitoring coverage for relevant techniques."
                ),
            ],
        )

        findings.append(finding)

    return findings


def main() -> None:
    """Display generated identity category findings."""

    findings = generate_category_findings()

    print(
        json.dumps(
            [finding.to_dict() for finding in findings],
            indent=2,
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
