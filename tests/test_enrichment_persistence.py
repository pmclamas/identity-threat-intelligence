"""Tests for MITRE ATT&CK enrichment persistence."""

import sqlite3

from contextlib import closing
from identity_threat_intelligence.database.database import DATABASE_FILE


def get_connection():
    """Open the database with foreign key enforcement."""

    connection = sqlite3.connect(DATABASE_FILE)
    try:
        connection.execute("PRAGMA foreign_keys = ON")
    except BaseException:
        connection.close()
        raise

    return connection


def test_threat_actors_exist():
    """The database must contain imported threat actors."""

    with closing(get_connection()) as connection:

        count = connection.execute(
            "SELECT COUNT(*) FROM threat_actors"
        ).fetchone()[0]

    assert count > 0


def test_relationships_exist():
    """The database must contain documented STIX relationships."""

    with closing(get_connection()) as connection:

        count = connection.execute(
            """
            SELECT COUNT(*)
            FROM mitre_actor_technique_relationships
            """
        ).fetchone()[0]

    assert count > 0


def test_unique_threat_actor_ids():
    """MITRE ATT&CK group identifiers must be unique."""

    with closing(get_connection()) as connection:

        rows = connection.execute(
            """
            SELECT attack_id, COUNT(*)
            FROM threat_actors
            WHERE attack_id IS NOT NULL
            GROUP BY attack_id
            HAVING COUNT(*) > 1
            """
        ).fetchall()

    assert rows == []


def test_unique_relationship_ids():
    """STIX relationship identifiers must be unique."""

    with closing(get_connection()) as connection:

        rows = connection.execute(
            """
            SELECT relationship_stix_id, COUNT(*)
            FROM mitre_actor_technique_relationships
            GROUP BY relationship_stix_id
            HAVING COUNT(*) > 1
            """
        ).fetchall()

    assert rows == []


def test_relationship_referential_integrity():
    """All relationships must reference existing actors and techniques."""

    with closing(get_connection()) as connection:

        violations = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

    assert violations == []


def test_database_integrity():
    """SQLite database integrity must be valid."""

    with closing(get_connection()) as connection:

        result = connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

    assert result == "ok"


def test_relationship_sources():
    """Every MITRE relationship must identify its source."""

    with closing(get_connection()) as connection:

        rows = connection.execute(
            """
            SELECT COUNT(*)
            FROM mitre_actor_technique_relationships
            WHERE source IS NULL
               OR TRIM(source) = ''
            """
        ).fetchone()[0]

    assert rows == 0
