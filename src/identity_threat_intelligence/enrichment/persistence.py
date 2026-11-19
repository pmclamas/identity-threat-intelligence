"""Persist MITRE ATT&CK threat actors and relationships in SQLite."""

import json
import logging
import sqlite3
from contextlib import closing

from identity_threat_intelligence.database.database import (
    DATABASE_FILE,
)

from identity_threat_intelligence.enrichment.correlations import (
    extract_actor_technique_relationships,
)

from identity_threat_intelligence.enrichment.threat_actors import (
    extract_threat_actors,
)

from identity_threat_intelligence.ingestion.mitre_attack import (
    INPUT_FILE,
    load_attack_data,
)


logger = logging.getLogger(__name__)


def get_connection() -> sqlite3.Connection:
    """Open the CTI database with foreign key enforcement."""

    connection = sqlite3.connect(DATABASE_FILE)

    try:
        connection.execute("PRAGMA foreign_keys = ON")
    except BaseException:
        connection.close()
        raise

    return connection


def import_threat_actors(
    connection: sqlite3.Connection,
    actors: list[dict],
) -> int:
    """Insert or update MITRE ATT&CK threat actors."""

    imported = 0

    for actor in actors:

        connection.execute(
            """
            INSERT INTO threat_actors (
                name,
                description,
                source,
                attack_id,
                stix_id,
                aliases
            )
            VALUES (?, ?, ?, ?, ?, ?)

            ON CONFLICT(attack_id)
            DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                source = excluded.source,
                stix_id = excluded.stix_id,
                aliases = excluded.aliases
            """,
            (
                actor["name"],
                actor["description"],
                "MITRE ATT&CK",
                actor["attack_id"],
                actor["stix_id"],
                json.dumps(actor["aliases"]),
            ),
        )

        imported += 1

    return imported


def import_relationships(
    connection: sqlite3.Connection,
    correlations: list[dict],
) -> int:
    """Insert or update MITRE ATT&CK actor-technique relationships."""

    imported = 0

    for correlation in correlations:

        actor = connection.execute(
            """
            SELECT id
            FROM threat_actors
            WHERE attack_id = ?
            """,
            (
                correlation["actor_attack_id"],
            ),
        ).fetchone()

        if actor is None:
            raise ValueError(
                "Unknown threat actor: "
                f"{correlation['actor_attack_id']}"
            )

        technique = connection.execute(
            """
            SELECT id
            FROM techniques
            WHERE attack_id = ?
            """,
            (
                correlation["technique_attack_id"],
            ),
        ).fetchone()

        if technique is None:
            raise ValueError(
                "Unknown ATT&CK technique: "
                f"{correlation['technique_attack_id']}"
            )

        connection.execute(
            """
            INSERT INTO mitre_actor_technique_relationships (
                actor_id,
                technique_id,
                relationship_stix_id,
                description,
                external_references,
                source
            )
            VALUES (?, ?, ?, ?, ?, ?)

            ON CONFLICT(relationship_stix_id)
            DO UPDATE SET
                actor_id = excluded.actor_id,
                technique_id = excluded.technique_id,
                description = excluded.description,
                external_references = excluded.external_references,
                source = excluded.source
            """,
            (
                actor[0],
                technique[0],
                correlation["relationship_stix_id"],
                correlation["description"],
                json.dumps(
                    correlation["external_references"]
                ),
                "MITRE ATT&CK",
            ),
        )

        imported += 1

    return imported


def run_enrichment() -> None:
    """Run the MITRE ATT&CK enrichment ingestion process."""

    logger.info("Starting MITRE ATT&CK enrichment.")

    bundle = load_attack_data(INPUT_FILE)

    actors = extract_threat_actors(bundle)

    correlations = extract_actor_technique_relationships(bundle)

    relevant_actor_ids = {
        correlation["actor_attack_id"]
        for correlation in correlations
    }

    relevant_actors = [
        actor
        for actor in actors
        if actor["attack_id"] in relevant_actor_ids
    ]

    logger.info(
        "Identified %s relevant threat actors.",
        len(relevant_actors),
    )

    logger.info(
        "Identified %s documented relationships.",
        len(correlations),
    )

    with closing(get_connection()) as connection:
        with connection:
            actor_count = import_threat_actors(
                connection,
                relevant_actors,
            )

            relationship_count = import_relationships(
                connection,
                correlations,
            )

    logger.info(
        "Processed %s threat actors.",
        actor_count,
    )

    logger.info(
        "Processed %s relationships.",
        relationship_count,
    )

    logger.info("MITRE ATT&CK enrichment completed.")


def main() -> None:
    """Execute the enrichment pipeline."""

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )

    try:
        run_enrichment()

    except Exception:
        logger.exception("Enrichment failed.")
        raise


if __name__ == "__main__":
    main()
