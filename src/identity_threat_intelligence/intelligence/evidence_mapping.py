"""Map intelligence findings to documented STIX evidence."""

from typing import Any

from identity_threat_intelligence.intelligence.evidence import (
    get_relationship_evidence,
)

from identity_threat_intelligence.intelligence.models import (
    IntelligenceFinding,
)

from identity_threat_intelligence.intelligence.category_evidence import (
    get_category_evidence,
)

def map_actor_technique_evidence(
    actor_ids: list[str],
    technique_ids: list[str],
) -> dict[str, Any]:
    """Retrieve evidence for each requested actor-technique pair."""

    expected_pairs = sorted(
        {
            (actor_id, technique_id)
            for actor_id in actor_ids
            for technique_id in technique_ids
        }
    )

    evidence_records = []
    missing_pairs = []
    covered_pairs = 0

    for actor_id, technique_id in expected_pairs:

        records = get_relationship_evidence(
            actor_attack_id=actor_id,
            technique_attack_id=technique_id,
        )

        if records:
            covered_pairs += 1
            evidence_records.extend(records)
        else:
            missing_pairs.append(
                {
                    "actor_id": actor_id,
                    "technique_id": technique_id,
                }
            )

    total_pairs = len(expected_pairs)

    coverage = (
        covered_pairs / total_pairs
        if total_pairs
        else 0.0
    )

    return {
        "expected_associations": total_pairs,
        "covered_associations": covered_pairs,
        "missing_associations": len(missing_pairs),
        "coverage_ratio": round(coverage, 4),
        "evidence_records": evidence_records,
        "missing_pairs": missing_pairs,
    }


def map_finding_evidence(
    finding: IntelligenceFinding,
) -> dict[str, Any]:
    """Map a finding to its supporting STIX relationships."""

    if finding.finding_type == "identity_category":
        category_id = finding.metrics.get("category_id")

        if not isinstance(category_id, str) or not category_id:
            raise ValueError(
                f"Missing category_id in finding {finding.finding_id}"
            )

        mapping = get_category_evidence(category_id)

        return {
            "finding_id": finding.finding_id,
            "finding_type": finding.finding_type,
            **mapping,
        }

    supported_types = {
        "technique_cooccurrence",
        "actor_similarity",
    }

    if finding.finding_type not in supported_types:
        return {
            "finding_id": finding.finding_id,
            "finding_type": finding.finding_type,
            "mapping_status": "not_supported",
            "reason": (
                "This finding type does not currently "
                "provide individual actor-technique pairs."
            ),
        }

    mapping = map_actor_technique_evidence(
        actor_ids=finding.actors,
        technique_ids=finding.techniques,
    )

    return {
        "finding_id": finding.finding_id,
        "finding_type": finding.finding_type,
        "mapping_status": "completed",
        **mapping,
    }
