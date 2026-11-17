
"""Tests for MITRE ATT&CK refresh preflight integrity."""

import sqlite3
from contextlib import closing

import pytest

from identity_threat_intelligence.database.database import (
    SCHEMA_FILE,
)
from identity_threat_intelligence.database.migrate import (
    MIGRATIONS_DIR,
)
from identity_threat_intelligence.ingestion.refresh_integrity import (
    assert_no_obsolete_mitre_records,
    find_obsolete_mitre_records,
)


@pytest.fixture
def connection(tmp_path):
    path = tmp_path / "refresh_integrity.db"

    with closing(sqlite3.connect(path)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")

        conn.executescript(
            SCHEMA_FILE.read_text(encoding="utf-8")
        )

        conn.executescript(
            (MIGRATIONS_DIR / "001_mitre_enrichment.sql")
            .read_text(encoding="utf-8")
        )

        conn.commit()
        yield conn


@pytest.fixture
def prepared():
    return {
        "techniques": [{"attack_id": "T1078"}],
        "actors": [{"attack_id": "G0001"}],
        "relationships": [
            {"relationship_stix_id": "relationship--current"}
        ],
    }


def test_empty_database_has_no_obsolete_records(
    connection,
    prepared,
):
    result = find_obsolete_mitre_records(connection, prepared)

    assert result == {
        "techniques": [],
        "threat_actors": [],
        "relationships": [],
    }

    assert_no_obsolete_mitre_records(connection, prepared)


def test_existing_current_records_are_accepted(
    connection,
    prepared,
):
    connection.execute(
        """
        INSERT INTO techniques (attack_id, name)
        VALUES ('T1078', 'Valid Accounts')
        """
    )

    connection.execute(
        """
        INSERT INTO threat_actors (name, attack_id, source)
        VALUES ('Current Group', 'G0001', 'MITRE ATT&CK')
        """
    )

    connection.execute(
        """
        INSERT INTO mitre_actor_technique_relationships (
            actor_id, technique_id, relationship_stix_id
        )
        VALUES (
            (SELECT id FROM threat_actors WHERE attack_id = 'G0001'),
            (SELECT id FROM techniques WHERE attack_id = 'T1078'),
            'relationship--current'
        )
        """
    )

    assert_no_obsolete_mitre_records(connection, prepared)


def test_obsolete_technique_is_detected(connection, prepared):
    connection.execute(
        """
        INSERT INTO techniques (attack_id, name)
        VALUES ('T9999', 'Obsolete Technique')
        """
    )

    result = find_obsolete_mitre_records(connection, prepared)

    assert result["techniques"] == ["T9999"]

    with pytest.raises(ValueError, match="Obsolete MITRE"):
        assert_no_obsolete_mitre_records(connection, prepared)


def test_obsolete_actor_is_detected(connection, prepared):
    connection.execute(
        """
        INSERT INTO threat_actors (name, attack_id, source)
        VALUES ('Obsolete Group', 'G9999', 'MITRE ATT&CK')
        """
    )

    result = find_obsolete_mitre_records(connection, prepared)

    assert result["threat_actors"] == ["G9999"]


def test_obsolete_relationship_is_detected(
    connection,
    prepared,
):
    connection.execute(
        """
        INSERT INTO techniques (attack_id, name)
        VALUES ('T1078', 'Valid Accounts')
        """
    )

    connection.execute(
        """
        INSERT INTO threat_actors (name, attack_id, source)
        VALUES ('Current Group', 'G0001', 'MITRE ATT&CK')
        """
    )

    connection.execute(
        """
        INSERT INTO mitre_actor_technique_relationships (
            actor_id, technique_id, relationship_stix_id
        )
        VALUES (
            (SELECT id FROM threat_actors WHERE attack_id = 'G0001'),
            (SELECT id FROM techniques WHERE attack_id = 'T1078'),
            'relationship--obsolete'
        )
        """
    )

    result = find_obsolete_mitre_records(connection, prepared)

    assert result["relationships"] == ["relationship--obsolete"]

    with pytest.raises(ValueError, match="Obsolete MITRE"):
        assert_no_obsolete_mitre_records(connection, prepared)