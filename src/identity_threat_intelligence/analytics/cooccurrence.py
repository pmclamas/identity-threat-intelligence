"""Technique co-occurrence analysis for Identity Threat Intelligence.

Identify identity-related ATT&CK techniques documented
for the same adversary groups.
"""

import json
from itertools import combinations

from identity_threat_intelligence.database.readonly import (
    open_readonly_connection,
)

from identity_threat_intelligence.analytics.attack_hierarchy import (
    classify_technique_pair,
)

def get_technique_actor_sets() -> dict[str, set[str]]:
    """Return distinct ATT&CK groups associated with each technique."""

    query = """
    SELECT DISTINCT
        t.attack_id AS technique_id,
        ta.attack_id AS actor_id

    FROM mitre_actor_technique_relationships AS r

    JOIN techniques AS t
        ON r.technique_id = t.id

    JOIN threat_actors AS ta
        ON r.actor_id = ta.id

    WHERE t.attack_id IS NOT NULL
      AND ta.attack_id IS NOT NULL

    ORDER BY t.attack_id, ta.attack_id
    """

    with open_readonly_connection() as connection:
        rows = connection.execute(query).fetchall()

    technique_actors = {}

    for row in rows:

        technique_id = row["technique_id"]
        actor_id = row["actor_id"]

        technique_actors.setdefault(
            technique_id,
            set(),
        ).add(actor_id)

    return technique_actors


def calculate_cooccurrence(
    technique_a: str,
    technique_b: str,
) -> dict:
    """Calculate co-occurrence metrics for two techniques."""

    if technique_a == technique_b:
        raise ValueError(
            "Co-occurrence requires two different techniques."
        )

    technique_actors = get_technique_actor_sets()

    if technique_a not in technique_actors:
        raise ValueError(
            f"Unknown or unassociated technique: {technique_a}"
        )

    if technique_b not in technique_actors:
        raise ValueError(
            f"Unknown or unassociated technique: {technique_b}"
        )

    actors_a = technique_actors[technique_a]
    actors_b = technique_actors[technique_b]

    shared_actors = actors_a & actors_b
    union_actors = actors_a | actors_b

    all_actors = set().union(
        *technique_actors.values()
    )

    support = (
        len(shared_actors) / len(all_actors)
        if all_actors
        else 0.0
    )

    jaccard = (
        len(shared_actors) / len(union_actors)
        if union_actors
        else 0.0
    )

    return {
        "technique_a": technique_a,
        "technique_b": technique_b,
        "actors_technique_a": len(actors_a),
        "actors_technique_b": len(actors_b),
        "shared_actor_count": len(shared_actors),
        "shared_actors": sorted(shared_actors),
        "support": round(support, 4),
        "jaccard_similarity": round(jaccard, 4),
    }

def get_top_cooccurring_pairs(
    limit: int = 10,
    min_shared: int = 2,
    hierarchy_mode: str = "all",
) -> list[dict]:
    """Rank technique pairs using optional ATT&CK hierarchy filters."""

    valid_modes = {
        "all",
        "exclude_parent_child",
        "different_families",
    }

    if limit < 1:
        raise ValueError(
            "Limit must be greater than zero."
        )

    if min_shared < 1:
        raise ValueError(
            "min_shared must be greater than zero."
        )

    if hierarchy_mode not in valid_modes:
        raise ValueError(
            f"Invalid hierarchy mode: {hierarchy_mode}"
        )

    technique_actors = get_technique_actor_sets()

    all_actors = set().union(
        *technique_actors.values()
    )

    total_actors = len(all_actors)

    results = []

    for technique_a, technique_b in combinations(
        sorted(technique_actors),
        2,
    ):

        classification = classify_technique_pair(
            technique_a,
            technique_b,
        )

        if (
            hierarchy_mode == "exclude_parent_child"
            and classification == "parent_child"
        ):
            continue

        if (
            hierarchy_mode == "different_families"
            and classification != "different_families"
        ):
            continue

        actors_a = technique_actors[technique_a]
        actors_b = technique_actors[technique_b]

        shared = actors_a & actors_b

        if len(shared) < min_shared:
            continue

        union = actors_a | actors_b

        results.append(
            {
                "technique_a": technique_a,
                "technique_b": technique_b,
                "hierarchy": classification,
                "shared_actor_count": len(shared),
                "shared_actors": sorted(shared),
                "support": round(
                    len(shared) / total_actors,
                    4,
                ),
                "jaccard_similarity": round(
                    len(shared) / len(union),
                    4,
                ),
            }
        )

    return sorted(
        results,
        key=lambda item: (
            -item["shared_actor_count"],
            -item["jaccard_similarity"],
            item["technique_a"],
            item["technique_b"],
        ),
    )[:limit]

def generate_cooccurrence_report() -> dict:
    """Generate a JSON-serializable co-occurrence report."""

    technique_actors = get_technique_actor_sets()

    all_actors = set().union(
        *technique_actors.values()
    )

    return {
        "analysis": "Identity Technique Co-occurrence",
        "source": "MITRE ATT&CK Enterprise",
        "total_techniques_with_actors": len(
            technique_actors
        ),
        "total_actors_analyzed": len(all_actors),
        "top_pairs": get_top_cooccurring_pairs(),
        "methodology": {
            "cooccurrence": (
                "Number of distinct ATT&CK groups associated "
                "with both techniques."
            ),
            "support": (
                "Shared groups divided by the number of distinct "
                "groups with at least one selected technique."
            ),
            "jaccard": (
                "Shared groups divided by groups associated "
                "with at least one of the two techniques."
            ),
        },
        "limitations": [
            "Co-occurrence does not establish temporal sequence.",
            "Co-occurrence does not prove use in the same incident.",
            "Results reflect documented ATT&CK relationships.",
            "Parent techniques and subtechniques are treated separately.",
            "ATT&CK documentation coverage varies between groups.",
        ],
    }


def main() -> None:
    """Display the co-occurrence report."""

    report = generate_cooccurrence_report()

    print(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
