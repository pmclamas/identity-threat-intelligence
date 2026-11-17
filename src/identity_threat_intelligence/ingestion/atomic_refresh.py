
"""Apply an ATT&CK data refresh in one SQLite transaction."""

import sqlite3
from typing import Any

from identity_threat_intelligence.database.database import (
    import_techniques_from_records,
)
from identity_threat_intelligence.enrichment.persistence import (
    import_relationships,
    import_threat_actors,
)
from identity_threat_intelligence.ingestion.ingestion_provenance import (
    record_successful_ingestion,
)
from identity_threat_intelligence.ingestion.refresh_integrity import (
    assert_no_obsolete_mitre_records,
    assert_persisted_actors_match,
    assert_persisted_relationships_match,
    assert_persisted_techniques_match,
    )


def execute_atomic_refresh(
    connection: sqlite3.Connection,
    prepared: dict[str, list[dict]],
    metadata: dict[str, Any],
) -> int:
    """Refresh data and record provenance in one transaction.

    Requires a migrated database, validated prepared records,
    and a connection without an active transaction.
    Returns the committed ingestion record ID.
    """

    if connection.in_transaction:
        raise RuntimeError(
            "Refresh requires a connection without an active transaction."
        )

    foreign_keys = connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0]

    if foreign_keys != 1:
        raise RuntimeError("SQLite foreign keys must be enabled.")

    schema_ready = connection.execute(
        """
        SELECT 1
        FROM sqlite_master
        WHERE type = 'table' AND name = 'ingestion_runs'
        """
    ).fetchone()

    if schema_ready is None:
        raise RuntimeError(
            "Ingestion provenance migration has not been applied."
        )

    expected = {
        "techniques": {
            item["attack_id"] for item in prepared["techniques"]
        },
        "threat_actors": {
            item["attack_id"] for item in prepared["actors"]
        },
        "relationships": {
            item["relationship_stix_id"]
            for item in prepared["relationships"]
        },
    }

    if any(
        len(expected[name]) != len(prepared[source])
        for name, source in (
            ("techniques", "techniques"),
            ("threat_actors", "actors"),
            ("relationships", "relationships"),
        )
    ):
        raise ValueError("Duplicate identifiers in prepared data.")

    count_fields = {
        "technique_count": "techniques",
        "actor_count": "actors",
        "relationship_count": "relationships",
    }

    for field, source in count_fields.items():
        if (
            type(metadata.get(field)) is not int
            or metadata[field] != len(prepared[source])
        ):
            raise ValueError(f"Inconsistent ingestion metadata: {field}")

    connection.execute("BEGIN IMMEDIATE")

    try:
        # Never silently retain obsolete MITRE records.
        assert_no_obsolete_mitre_records(connection, prepared)

        import_techniques_from_records(
            connection, prepared["techniques"]
        )

        import_threat_actors(
            connection, prepared["actors"]
        )

        import_relationships(
            connection, prepared["relationships"]
        )

        queries = {
            "techniques": """
                SELECT attack_id FROM techniques
                WHERE source = 'MITRE ATT&CK'
            """,
            "threat_actors": """
                SELECT attack_id FROM threat_actors
                WHERE source = 'MITRE ATT&CK'
            """,
            "relationships": """
                SELECT relationship_stix_id
                FROM mitre_actor_technique_relationships
                WHERE source = 'MITRE ATT&CK'
            """,
        }

        for entity, sql in queries.items():
            actual = {
                row[0] for row in connection.execute(sql)
            }

            if actual != expected[entity]:
                raise RuntimeError(
                    f"Persisted {entity} do not match prepared data."
                )

        assert_persisted_techniques_match(
            connection,
            prepared["techniques"],
        )

        assert_persisted_actors_match(
            connection,
            prepared["actors"],
        )

        assert_persisted_relationships_match(
            connection,
            prepared["relationships"],
        )

        if connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall():
            raise RuntimeError("Foreign key integrity check failed.")

        if connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] != "ok":
            raise RuntimeError("SQLite integrity check failed.")

        record_id = record_successful_ingestion(
            connection, metadata
        )

        connection.commit()
        return record_id

    except Exception:
        connection.rollback()
        raise