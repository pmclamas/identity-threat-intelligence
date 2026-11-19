"""Shared identity technique analysis.

Analyze documented MITRE ATT&CK relationships between
adversary groups and identity-related techniques.
"""

import json

from identity_threat_intelligence.database.readonly import (
    open_readonly_connection,
)


def get_technique_distribution() -> list[dict]:
    """Return the number of distinct groups associated with each technique.

    Includes techniques with zero documented group associations.
    """

    query = """
    SELECT
        t.attack_id AS technique_id,
        t.name AS technique_name,
        COUNT(DISTINCT r.actor_id) AS actor_count

    FROM techniques AS t

    LEFT JOIN mitre_actor_technique_relationships AS r
        ON t.id = r.technique_id

    GROUP BY
        t.id,
        t.attack_id,
        t.name

    ORDER BY
        actor_count DESC,
        t.attack_id ASC
    """

    with open_readonly_connection() as connection:
        rows = connection.execute(query).fetchall()

    return [dict(row) for row in rows]


def get_actors_by_technique(
    technique_id: str,
) -> list[dict]:
    """Return groups associated with a specific ATT&CK technique."""

    query = """
    SELECT DISTINCT
        ta.attack_id AS actor_id,
        ta.name AS actor_name

    FROM mitre_actor_technique_relationships AS r

    JOIN threat_actors AS ta
        ON r.actor_id = ta.id

    JOIN techniques AS t
        ON r.technique_id = t.id

    WHERE t.attack_id = ?

    ORDER BY ta.name ASC, ta.attack_id ASC
    """

    with open_readonly_connection() as connection:
        rows = connection.execute(
            query,
            (technique_id,),
        ).fetchall()

    return [dict(row) for row in rows]


def get_shared_techniques_between_actors(
    actor_a: str,
    actor_b: str,
) -> list[dict]:
    """Return techniques documented for both selected groups."""

    query = """
    SELECT DISTINCT
        t.attack_id AS technique_id,
        t.name AS technique_name

    FROM techniques AS t

    JOIN mitre_actor_technique_relationships AS r1
        ON t.id = r1.technique_id

    JOIN threat_actors AS a1
        ON r1.actor_id = a1.id

    JOIN mitre_actor_technique_relationships AS r2
        ON t.id = r2.technique_id

    JOIN threat_actors AS a2
        ON r2.actor_id = a2.id

    WHERE a1.attack_id = ?
      AND a2.attack_id = ?

    ORDER BY t.attack_id ASC
    """

    with open_readonly_connection() as connection:
        rows = connection.execute(
            query,
            (actor_a, actor_b),
        ).fetchall()

    return [dict(row) for row in rows]


def get_single_actor_techniques() -> list[dict]:
    """Find techniques associated with exactly one group in this dataset."""

    query = """
    SELECT
        t.attack_id AS technique_id,
        t.name AS technique_name,
        MIN(ta.attack_id) AS actor_id,
        MIN(ta.name) AS actor_name

    FROM techniques AS t

    JOIN mitre_actor_technique_relationships AS r
        ON t.id = r.technique_id

    JOIN threat_actors AS ta
        ON r.actor_id = ta.id

    GROUP BY
        t.id,
        t.attack_id,
        t.name

    HAVING COUNT(DISTINCT ta.id) = 1

    ORDER BY t.attack_id ASC
    """

    with open_readonly_connection() as connection:
        rows = connection.execute(query).fetchall()

    return [dict(row) for row in rows]


def generate_shared_technique_report() -> dict:
    """Generate a JSON-serializable shared-technique report."""

    distribution = get_technique_distribution()

    single_actor = get_single_actor_techniques()

    return {
        "analysis": "Shared Identity Techniques",
        "source": "MITRE ATT&CK Enterprise",
        "total_techniques": len(distribution),
        "techniques_with_multiple_actors": sum(
            1
            for technique in distribution
            if technique["actor_count"] > 1
        ),
        "techniques_with_one_actor": len(single_actor),
        "techniques_without_actors": sum(
            1
            for technique in distribution
            if technique["actor_count"] == 0
        ),
        "technique_distribution": distribution,
        "single_actor_techniques": single_actor,
        "limitations": [
            "Associations represent documented ATT&CK relationships.",
            "Single-actor associations do not imply exclusivity.",
            "Technique counts do not measure attack frequency.",
            "Results depend on the selected identity technique catalog.",
        ],
    }


def main() -> None:
    """Display shared-technique analytics."""

    report = generate_shared_technique_report()

    print(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
