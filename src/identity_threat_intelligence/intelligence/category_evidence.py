
"""Map identity attack categories to documented STIX evidence."""

from contextlib import closing
from typing import Any

from identity_threat_intelligence.analytics.identity_categories import (
    load_categories,
    load_technique_categories,
)
from identity_threat_intelligence.analytics.metrics import (
    get_database_connection,
)
from identity_threat_intelligence.intelligence.evidence import (
    get_relationship_evidence,
)


def get_category_evidence(category_id: str) -> dict[str, Any]:
    """Map a category to its classified techniques and STIX evidence."""

    if not isinstance(category_id, str) or not category_id.strip():
        raise ValueError("Category ID must be a non-empty string.")

    categories = load_categories()

    if category_id not in categories:
        raise ValueError(f"Unknown identity category: {category_id}")

    mappings = load_technique_categories()

    category_mappings = sorted(
        (
            {
                "technique_id": mapping["technique_id"],
                "rationale": mapping["rationale"],
            }
            for mapping in mappings
            if mapping["category_id"] == category_id
        ),
        key=lambda mapping: mapping["technique_id"],
    )

    technique_ids = sorted({
        mapping["technique_id"]
        for mapping in category_mappings
    })

    # Select only relationships documented in the database.
    with closing(get_database_connection()) as connection:
        if technique_ids:
            placeholders = ",".join("?" for _ in technique_ids)

            rows = connection.execute(
                f"""
                SELECT DISTINCT
                    a.attack_id AS actor_id,
                    t.attack_id AS technique_id
                FROM mitre_actor_technique_relationships AS r
                JOIN threat_actors AS a
                    ON a.id = r.actor_id
                JOIN techniques AS t
                    ON t.id = r.technique_id
                WHERE t.attack_id IN ({placeholders})
                ORDER BY a.attack_id, t.attack_id
                """,
                technique_ids,
            ).fetchall()
        else:
            rows = []

    documented_pairs = sorted({
        (row["actor_id"], row["technique_id"])
        for row in rows
    })

    actor_ids = sorted({
        actor_id
        for actor_id, _ in documented_pairs
    })

    techniques_with_actors = {
        technique_id
        for _, technique_id in documented_pairs
    }

    evidence_records = []
    missing_pairs = []
    covered_associations = 0

    for actor_id, technique_id in documented_pairs:
        records = get_relationship_evidence(
            actor_attack_id=actor_id,
            technique_attack_id=technique_id,
        )

        if records:
            covered_associations += 1
            evidence_records.extend(records)
        else:
            missing_pairs.append({
                "actor_id": actor_id,
                "technique_id": technique_id,
            })

    expected = len(documented_pairs)

    return {
        "category_id": category_id,
        "category_name": categories[category_id]["category_name"],
        "category_description": categories[category_id]["description"],
        "mapping_status": "completed",
        "technique_mappings": category_mappings,
        "technique_ids": technique_ids,
        "actor_ids": actor_ids,
        "technique_count": len(technique_ids),
        "actor_count": len(actor_ids),
        "expected_associations": expected,
        "covered_associations": covered_associations,
        "missing_associations": len(missing_pairs),
        "coverage_ratio": (
            round(covered_associations / expected, 4)
            if expected
            else None
        ),
        "techniques_without_actors": sorted(
            set(technique_ids) - techniques_with_actors
        ),
        "evidence_records": evidence_records,
        "missing_pairs": missing_pairs,
        "methodology": (
            "Technique membership and classification rationale "
            "come from the project taxonomy. Actor-technique "
            "pairs come exclusively from documented SQLite "
            "STIX relationships. No Cartesian product is used."
        ),
    }
