"""Behavioral similarity analysis for MITRE ATT&CK threat actors."""

from itertools import combinations

from identity_threat_intelligence.database.readonly import (
    open_readonly_connection,
)


def get_actor_technique_sets() -> dict[str, set[str]]:
    """Return documented identity techniques grouped by ATT&CK actor ID."""

    query = """
    SELECT DISTINCT
        ta.attack_id AS actor_attack_id,
        t.attack_id AS technique_attack_id

    FROM mitre_actor_technique_relationships AS r

    JOIN threat_actors AS ta
        ON r.actor_id = ta.id

    JOIN techniques AS t
        ON r.technique_id = t.id

    WHERE ta.attack_id IS NOT NULL
      AND t.attack_id IS NOT NULL

    ORDER BY ta.attack_id, t.attack_id
    """

    with open_readonly_connection() as connection:
        rows = connection.execute(query).fetchall()

    actor_techniques = {}

    for row in rows:
        actor_id = row["actor_attack_id"]
        technique_id = row["technique_attack_id"]

        actor_techniques.setdefault(actor_id, set()).add(
            technique_id
        )

    return actor_techniques


def jaccard_similarity(
    set_a: set[str],
    set_b: set[str],
) -> float:
    """Calculate Jaccard similarity between two technique sets."""

    union = set_a | set_b

    if not union:
        return 0.0

    intersection = set_a & set_b

    return len(intersection) / len(union)


def compare_actors(
    actor_a: str,
    actor_b: str,
) -> dict:
    """Compare documented identity techniques of two ATT&CK groups."""

    actor_techniques = get_actor_technique_sets()

    if actor_a not in actor_techniques:
        raise ValueError(f"Unknown actor: {actor_a}")

    if actor_b not in actor_techniques:
        raise ValueError(f"Unknown actor: {actor_b}")

    techniques_a = actor_techniques[actor_a]
    techniques_b = actor_techniques[actor_b]

    shared = techniques_a & techniques_b
    union = techniques_a | techniques_b

    return {
        "actor_a": actor_a,
        "actor_b": actor_b,
        "techniques_actor_a": len(techniques_a),
        "techniques_actor_b": len(techniques_b),
        "shared_techniques_count": len(shared),
        "union_techniques_count": len(union),
        "shared_techniques": sorted(shared),
        "similarity_score": round(
            jaccard_similarity(techniques_a, techniques_b),
            4,
        ),
    }


def get_most_similar_actor_pairs(
    limit: int = 10,
    min_shared: int = 2,
) -> list[dict]:
    """Rank actor pairs by documented technique-set similarity."""

    if limit < 1:
        raise ValueError("Limit must be greater than zero.")

    if min_shared < 1:
        raise ValueError("min_shared must be greater than zero.")

    actor_techniques = get_actor_technique_sets()

    results = []

    for actor_a, actor_b in combinations(
        sorted(actor_techniques),
        2,
    ):
        techniques_a = actor_techniques[actor_a]
        techniques_b = actor_techniques[actor_b]

        shared = techniques_a & techniques_b

        if len(shared) < min_shared:
            continue

        union = techniques_a | techniques_b

        results.append(
            {
                "actor_a": actor_a,
                "actor_b": actor_b,
                "shared_techniques_count": len(shared),
                "shared_techniques": sorted(shared),
                "similarity_score": round(
                    len(shared) / len(union),
                    4,
                ),
            }
        )

    return sorted(
        results,
        key=lambda result: (
            -result["similarity_score"],
            -result["shared_techniques_count"],
            result["actor_a"],
            result["actor_b"],
        ),
    )[:limit]


def main() -> None:
    """Display the most similar documented actor pairs."""

    results = get_most_similar_actor_pairs(
        limit=10,
        min_shared=2,
    )

    print("\nTOP BEHAVIORAL SIMILARITIES")
    print("-" * 75)

    print(
        f"{'ACTOR A':<12}"
        f"{'ACTOR B':<12}"
        f"{'SHARED':<12}"
        f"{'JACCARD':<12}"
    )

    print("-" * 75)

    for result in results:
        print(
            f"{result['actor_a']:<12}"
            f"{result['actor_b']:<12}"
            f"{result['shared_techniques_count']:<12}"
            f"{result['similarity_score']:<12.4f}"
        )


if __name__ == "__main__":
    main()
