"""Core analytics metrics for the Identity Threat Intelligence Platform."""

import sqlite3

from identity_threat_intelligence.database.database import DATABASE_FILE
from identity_threat_intelligence.database.readonly import (
    open_readonly_connection,
)


def get_database_connection() -> sqlite3.Connection:
    """Create a read-only connection to the CTI database."""

    if not DATABASE_FILE.is_file():
        raise FileNotFoundError(
            f"CTI database not found: {DATABASE_FILE}"
        )

    connection = sqlite3.connect(
        DATABASE_FILE.as_uri() + "?mode=ro",
        uri=True,
    )

    connection.row_factory = sqlite3.Row

    return connection


def get_overview_metrics() -> dict:
    """Calculate general metrics for the identity CTI dataset."""

    with open_readonly_connection() as connection:

        total_techniques = connection.execute(
            """
            SELECT COUNT(*)
            FROM techniques
            """
        ).fetchone()[0]

        total_actors = connection.execute(
            """
            SELECT COUNT(*)
            FROM threat_actors
            WHERE source = 'MITRE ATT&CK'
            """
        ).fetchone()[0]

        total_relationships = connection.execute(
            """
            SELECT COUNT(*)
            FROM mitre_actor_technique_relationships
            """
        ).fetchone()[0]

        techniques_with_actors = connection.execute(
            """
            SELECT COUNT(DISTINCT technique_id)
            FROM mitre_actor_technique_relationships
            """
        ).fetchone()[0]

        actors_with_techniques = connection.execute(
            """
            SELECT COUNT(DISTINCT actor_id)
            FROM mitre_actor_technique_relationships
            """
        ).fetchone()[0]

        distinct_actor_technique_pairs = connection.execute(
            """
            SELECT COUNT(*)
            FROM (
                SELECT DISTINCT actor_id, technique_id
                FROM mitre_actor_technique_relationships
            )
            """
        ).fetchone()[0]

    technique_coverage = (
        techniques_with_actors / total_techniques * 100
        if total_techniques
        else 0.0
    )

    actor_coverage = (
        actors_with_techniques / total_actors * 100
        if total_actors
        else 0.0
    )

    average_techniques_per_actor = (
        distinct_actor_technique_pairs / actors_with_techniques
        if actors_with_techniques
        else 0.0
    )

    return {
        "total_techniques": total_techniques,
        "total_threat_actors": total_actors,
        "total_relationships": total_relationships,
        "distinct_actor_technique_pairs": distinct_actor_technique_pairs,
        "techniques_with_actors": techniques_with_actors,
        "actors_with_techniques": actors_with_techniques,
        "technique_coverage_percent": round(
            technique_coverage, 2
        ),
        "actor_coverage_percent": round(
            actor_coverage, 2
        ),
        "average_techniques_per_actor": round(
            average_techniques_per_actor, 2
        ),
    }
