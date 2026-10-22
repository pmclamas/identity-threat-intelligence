"""Retrieve evidence supporting ATT&CK group-technique associations."""

import json
import sqlite3
from typing import Any

from identity_threat_intelligence.analytics.metrics import (
    get_database_connection,
)


def parse_external_references(
    raw_references: str | None,
) -> list[dict[str, Any]]:
    """Parse external references stored as JSON text."""

    if not raw_references:
        return []

    try:
        references = json.loads(raw_references)
    except (json.JSONDecodeError, TypeError):
        return []

    if not isinstance(references, list):
        return []

    return [
        reference
        for reference in references
        if isinstance(reference, dict)
    ]


def get_relationship_evidence(
    actor_attack_id: str,
    technique_attack_id: str,
) -> list[dict]:
    """Retrieve STIX evidence for an actor-technique association."""

    if not isinstance(actor_attack_id, str) or not actor_attack_id.strip():
        raise ValueError(
            "Actor ATT&CK ID must be a non-empty string."
        )

    if not isinstance(technique_attack_id, str) or not technique_attack_id.strip():
        raise ValueError(
            "Technique ATT&CK ID must be a non-empty string."
        )

    connection = get_database_connection()

    try:
        connection.row_factory = sqlite3.Row

        cursor = connection.execute(
            """
            SELECT
                r.id AS relationship_db_id,
                r.relationship_stix_id,
                r.description,
                r.external_references,
                r.source,
                a.attack_id AS actor_attack_id,
                a.name AS actor_name,
                a.stix_id AS actor_stix_id,
                t.attack_id AS technique_attack_id,
                t.name AS technique_name,
                t.url AS technique_url

            FROM mitre_actor_technique_relationships AS r

            JOIN threat_actors AS a
                ON r.actor_id = a.id

            JOIN techniques AS t
                ON r.technique_id = t.id

            WHERE a.attack_id = ?
              AND t.attack_id = ?

            ORDER BY r.relationship_stix_id, r.id
            """,
            (
                actor_attack_id,
                technique_attack_id,
            ),
        )

        rows = cursor.fetchall()

        evidence = []

        for row in rows:

            evidence.append(
                {
                    "relationship_db_id": row[
                        "relationship_db_id"
                    ],
                    "relationship_stix_id": row[
                        "relationship_stix_id"
                    ],
                    "actor": {
                        "attack_id": row["actor_attack_id"],
                        "name": row["actor_name"],
                        "stix_id": row["actor_stix_id"],
                    },
                    "technique": {
                        "attack_id": row[
                            "technique_attack_id"
                        ],
                        "name": row["technique_name"],
                        "url": row["technique_url"],
                    },
                    "description": row["description"],
                    "external_references": (
                        parse_external_references(
                            row["external_references"]
                        )
                    ),
                    "source": row["source"],
                }
            )

        return evidence

    finally:
        connection.close()
