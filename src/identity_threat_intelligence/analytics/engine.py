"""Identity Threat Intelligence Analytics Engine."""

import json

from identity_threat_intelligence.analytics.metrics import (
    get_overview_metrics,
)
from identity_threat_intelligence.database.readonly import (
    open_readonly_connection,
)


def get_top_techniques(limit: int = 10) -> list[dict]:
    """Rank techniques by the number of distinct associated actors."""

    if limit < 1:
        raise ValueError("Limit must be greater than zero.")

    query = """
    SELECT
        t.attack_id,
        t.name,
        COUNT(DISTINCT r.actor_id) AS actor_count

    FROM techniques AS t

    JOIN mitre_actor_technique_relationships AS r
        ON t.id = r.technique_id

    GROUP BY t.id, t.attack_id, t.name

    ORDER BY actor_count DESC, t.attack_id ASC

    LIMIT ?
    """

    with open_readonly_connection() as connection:
        rows = connection.execute(query, (limit,)).fetchall()

    return [dict(row) for row in rows]


def get_top_actors(limit: int = 10) -> list[dict]:
    """Rank actors by their number of distinct identity techniques."""

    if limit < 1:
        raise ValueError("Limit must be greater than zero.")

    query = """
    SELECT
        ta.attack_id,
        ta.name,
        COUNT(DISTINCT r.technique_id) AS technique_count

    FROM threat_actors AS ta

    JOIN mitre_actor_technique_relationships AS r
        ON ta.id = r.actor_id

    GROUP BY ta.id, ta.attack_id, ta.name

    ORDER BY technique_count DESC, ta.attack_id ASC

    LIMIT ?
    """

    with open_readonly_connection() as connection:
        rows = connection.execute(query, (limit,)).fetchall()

    return [dict(row) for row in rows]


def get_actor_profile(attack_id: str) -> dict | None:
    """Return an actor profile and its documented identity techniques."""

    with open_readonly_connection() as connection:

        actor = connection.execute(
            """
            SELECT
                attack_id,
                name,
                description,
                aliases,
                source

            FROM threat_actors

            WHERE attack_id = ?
            """,
            (attack_id,),
        ).fetchone()

        if actor is None:
            return None

        techniques = connection.execute(
            """
            SELECT DISTINCT
                t.attack_id,
                t.name,
                t.tactics

            FROM techniques AS t

            JOIN mitre_actor_technique_relationships AS r
                ON t.id = r.technique_id

            JOIN threat_actors AS ta
                ON ta.id = r.actor_id

            WHERE ta.attack_id = ?

            ORDER BY t.attack_id
            """,
            (attack_id,),
        ).fetchall()

    profile = dict(actor)

    profile["techniques"] = [
        dict(technique)
        for technique in techniques
    ]

    profile["technique_count"] = len(profile["techniques"])

    try:
        profile["aliases"] = json.loads(
            profile["aliases"] or "[]"
        )
    except json.JSONDecodeError as error:
        raise ValueError(
            f"Invalid aliases JSON for actor {attack_id}"
        ) from error

    return profile


def generate_analytics_report() -> dict:
    """Generate a JSON-serializable analytics report."""

    return {
        "project": "Identity Threat Intelligence Analytics Platform",
        "data_source": "MITRE ATT&CK Enterprise",
        "metrics": get_overview_metrics(),
        "top_techniques": get_top_techniques(),
        "top_threat_actors": get_top_actors(),
        "methodology": {
            "technique_ranking": (
                "Number of distinct ATT&CK groups associated "
                "with each selected technique."
            ),
            "actor_ranking": (
                "Number of distinct selected identity techniques "
                "documented for each ATT&CK group."
            ),
        },
        "limitations": [
            "Rankings reflect ATT&CK documentation coverage.",
            "Rankings do not measure real-world attack frequency.",
            "Rankings do not establish threat actor severity.",
            "The dataset contains a curated identity-related subset.",
        ],
    }


def main() -> None:
    """Display the analytics report as formatted JSON."""

    report = generate_analytics_report()

    print(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
