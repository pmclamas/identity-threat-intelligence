
"""Tests for atomic MITRE ATT&CK data refreshes."""

import sqlite3
from contextlib import closing

import pytest

from identity_threat_intelligence.database.database import (
    SCHEMA_FILE,
)
from identity_threat_intelligence.database.migrate import (
    MIGRATIONS_DIR,
)
from identity_threat_intelligence.ingestion import atomic_refresh


@pytest.fixture
def connection(tmp_path):
    path = tmp_path / "atomic_refresh.db"

    with closing(sqlite3.connect(path)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")

        conn.executescript(
            SCHEMA_FILE.read_text(encoding="utf-8")
        )

        for name in (
            "001_mitre_enrichment.sql",
            "002_ingestion_provenance.sql",
        ):
            conn.executescript(
                (MIGRATIONS_DIR / name).read_text(encoding="utf-8")
            )

        conn.commit()
        yield conn


@pytest.fixture
def prepared():
    return {
        "techniques": [{
            "attack_id": "T1078",
            "name": "Valid Accounts",
            "description": "Test technique",
            "tactics": "persistence",
            "url": "https://attack.mitre.org/techniques/T1078/",
            "is_subtechnique": False,
        }],
        "actors": [{
            "attack_id": "G0001",
            "name": "Test Group",
            "stix_id": "intrusion-set--test",
            "description": "Test actor",
            "aliases": [],
        }],
        "relationships": [{
            "actor_attack_id": "G0001",
            "technique_attack_id": "T1078",
            "relationship_stix_id": "relationship--test",
            "description": "Test relationship",
            "external_references": [],
        }],
    }


@pytest.fixture
def metadata():
    return {
        "source_name": "enterprise-attack.json",
        "source_sha256": "a" * 64,
        "taxonomy_sha256": {
            "identity_attack_categories.csv": "b" * 64,
            "identity_technique_categories.csv": "c" * 64,
            "identity_technique_selection.csv": "d" * 64,
        },
        "code_revision": None,
        "code_working_tree_dirty": False,
        "technique_count": 1,
        "actor_count": 1,
        "relationship_count": 1,
    }


def count_rows(connection, table):
    return connection.execute(
        f"SELECT COUNT(*) FROM {table}"
    ).fetchone()[0]


def test_atomic_refresh_commits_data_and_lineage(
    connection, prepared, metadata
):
    record_id = atomic_refresh.execute_atomic_refresh(
        connection, prepared, metadata
    )

    assert isinstance(record_id, int)
    assert count_rows(connection, "techniques") == 1
    assert count_rows(connection, "threat_actors") == 1
    assert count_rows(
        connection, "mitre_actor_technique_relationships"
    ) == 1
    assert count_rows(connection, "ingestion_runs") == 1
    assert connection.in_transaction is False
    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


def test_refresh_rolls_back_when_provenance_fails(
    connection, prepared, metadata, monkeypatch
):
    def broken_record(*args, **kwargs):
        raise RuntimeError("Simulated provenance failure")

    monkeypatch.setattr(
        atomic_refresh,
        "record_successful_ingestion",
        broken_record,
    )

    with pytest.raises(RuntimeError, match="provenance failure"):
        atomic_refresh.execute_atomic_refresh(
            connection, prepared, metadata
        )

    for table in (
        "techniques",
        "threat_actors",
        "mitre_actor_technique_relationships",
        "ingestion_runs",
    ):
        assert count_rows(connection, table) == 0


def test_refresh_rejects_obsolete_records(
    connection, prepared, metadata
):
    connection.execute(
        """
        INSERT INTO techniques (attack_id, name)
        VALUES ('T9999', 'Obsolete Technique')
        """
    )
    connection.commit()

    with pytest.raises(ValueError, match="Obsolete MITRE"):
        atomic_refresh.execute_atomic_refresh(
            connection, prepared, metadata
        )

    assert count_rows(connection, "techniques") == 1
    assert count_rows(connection, "ingestion_runs") == 0


def test_refresh_is_idempotent_for_entities(
    connection, prepared, metadata
):
    atomic_refresh.execute_atomic_refresh(
        connection, prepared, metadata
    )

    original_ids = (
        connection.execute(
            "SELECT id FROM techniques WHERE attack_id = 'T1078'"
        ).fetchone()[0],
        connection.execute(
            "SELECT id FROM threat_actors WHERE attack_id = 'G0001'"
        ).fetchone()[0],
    )

    atomic_refresh.execute_atomic_refresh(
        connection, prepared, metadata
    )

    updated_ids = (
        connection.execute(
            "SELECT id FROM techniques WHERE attack_id = 'T1078'"
        ).fetchone()[0],
        connection.execute(
            "SELECT id FROM threat_actors WHERE attack_id = 'G0001'"
        ).fetchone()[0],
    )

    assert updated_ids == original_ids
    assert count_rows(connection, "techniques") == 1
    assert count_rows(connection, "threat_actors") == 1
    assert count_rows(
        connection, "mitre_actor_technique_relationships"
    ) == 1

    # Two successful executions produce two history records.
    assert count_rows(connection, "ingestion_runs") == 2


def test_refresh_rolls_back_on_actor_name_conflict(
    connection, prepared, metadata
):
    """An actor uniqueness conflict must roll back technique imports."""

    connection.execute(
        """
        INSERT INTO threat_actors (name, attack_id, source)
        VALUES ('Test Group', 'G9999', 'External source')
        """
    )
    connection.commit()

    with pytest.raises(sqlite3.IntegrityError):
        atomic_refresh.execute_atomic_refresh(
            connection, prepared, metadata
        )

    assert count_rows(connection, "techniques") == 0
    assert count_rows(connection, "threat_actors") == 1
    assert count_rows(
        connection, "mitre_actor_technique_relationships"
    ) == 0
    assert count_rows(connection, "ingestion_runs") == 0
    assert connection.in_transaction is False


def test_refresh_rolls_back_on_invalid_provenance(
    connection, prepared, metadata
):
    """Invalid provenance must not leave MITRE records committed."""

    metadata["source_sha256"] = "invalid"

    with pytest.raises(ValueError, match="Invalid source SHA-256"):
        atomic_refresh.execute_atomic_refresh(
            connection, prepared, metadata
        )

    for table in (
        "techniques",
        "threat_actors",
        "mitre_actor_technique_relationships",
        "ingestion_runs",
    ):
        assert count_rows(connection, table) == 0

    assert connection.in_transaction is False


def test_refresh_updates_existing_relationship(
    connection, prepared, metadata
):
    """A repeated refresh updates evidence without duplicating it."""

    atomic_refresh.execute_atomic_refresh(
        connection, prepared, metadata
    )

    original_id = connection.execute(
        """
        SELECT id
        FROM mitre_actor_technique_relationships
        WHERE relationship_stix_id = 'relationship--test'
        """
    ).fetchone()[0]

    prepared["relationships"][0]["description"] = (
        "Updated relationship evidence"
    )

    atomic_refresh.execute_atomic_refresh(
        connection, prepared, metadata
    )

    row = connection.execute(
        """
        SELECT id, description
        FROM mitre_actor_technique_relationships
        WHERE relationship_stix_id = 'relationship--test'
        """
    ).fetchone()

    assert row == (
        original_id,
        "Updated relationship evidence",
    )

    assert count_rows(
        connection, "mitre_actor_technique_relationships"
    ) == 1
    assert count_rows(connection, "ingestion_runs") == 2


def test_refresh_rejects_active_transaction(
    connection, prepared, metadata
):
    """Never take control of an existing caller transaction."""

    connection.execute("BEGIN")

    try:
        with pytest.raises(
            RuntimeError, match="active transaction"
        ):
            atomic_refresh.execute_atomic_refresh(
                connection, prepared, metadata
            )

        assert connection.in_transaction is True
        assert count_rows(connection, "ingestion_runs") == 0

    finally:
        connection.rollback()


def test_refresh_verifies_persisted_technique_content(
    connection, prepared, metadata
):
    """A valid refresh must preserve all prepared technique fields."""

    atomic_refresh.execute_atomic_refresh(
        connection, prepared, metadata
    )

    row = connection.execute(
        """
        SELECT name, description, tactics, url, is_subtechnique
        FROM techniques
        WHERE attack_id = 'T1078'
        """
    ).fetchone()

    technique = prepared["techniques"][0]

    assert row == (
        technique["name"],
        technique["description"],
        technique["tactics"],
        technique["url"],
        0,
    )


def test_refresh_rolls_back_on_technique_content_mismatch(
    connection, prepared, metadata, monkeypatch
):
    """Detect incorrect persisted content despite matching identifiers."""

    original_import = (
        atomic_refresh.import_techniques_from_records
    )

    def corrupting_import(conn, techniques):
        count = original_import(conn, techniques)

        conn.execute(
            """
            UPDATE techniques
            SET description = 'Corrupted description'
            WHERE attack_id = 'T1078'
            """
        )

        return count

    monkeypatch.setattr(
        atomic_refresh,
        "import_techniques_from_records",
        corrupting_import,
    )

    with pytest.raises(
        RuntimeError,
        match="Persisted MITRE techniques do not match",
    ):
        atomic_refresh.execute_atomic_refresh(
            connection, prepared, metadata
        )

    assert count_rows(connection, "techniques") == 0
    assert count_rows(connection, "threat_actors") == 0
    assert count_rows(
        connection,
        "mitre_actor_technique_relationships",
    ) == 0
    assert count_rows(connection, "ingestion_runs") == 0
    assert connection.in_transaction is False


def test_refresh_verifies_persisted_actor_content(
    connection, prepared, metadata
):
    """A valid refresh must preserve all prepared actor fields."""

    atomic_refresh.execute_atomic_refresh(
        connection, prepared, metadata
    )

    row = connection.execute(
        """
        SELECT name, description, stix_id, aliases, source
        FROM threat_actors
        WHERE attack_id = 'G0001'
        """
    ).fetchone()

    assert row[:3] == (
        prepared["actors"][0]["name"],
        prepared["actors"][0]["description"],
        prepared["actors"][0]["stix_id"],
    )

    import json

    assert json.loads(row[3]) == prepared["actors"][0]["aliases"]
    assert row[4] == "MITRE ATT&CK"


def test_refresh_rolls_back_on_actor_content_mismatch(
    connection, prepared, metadata, monkeypatch
):
    """Detect corrupted actor content despite matching IDs."""

    original_import = atomic_refresh.import_threat_actors

    def corrupting_import(conn, actors):
        count = original_import(conn, actors)

        conn.execute(
            """
            UPDATE threat_actors
            SET description = 'Corrupted actor description'
            WHERE attack_id = 'G0001'
            """
        )

        return count

    monkeypatch.setattr(
        atomic_refresh,
        "import_threat_actors",
        corrupting_import,
    )

    with pytest.raises(
        RuntimeError,
        match="Persisted MITRE threat actors do not match",
    ):
        atomic_refresh.execute_atomic_refresh(
            connection, prepared, metadata
        )

    for table in (
        "techniques",
        "threat_actors",
        "mitre_actor_technique_relationships",
        "ingestion_runs",
    ):
        assert count_rows(connection, table) == 0

    assert connection.in_transaction is False


def test_refresh_rolls_back_on_invalid_actor_aliases(
    connection, prepared, metadata, monkeypatch
):
    """Invalid persisted JSON aliases must fail the refresh."""

    original_import = atomic_refresh.import_threat_actors

    def corrupting_import(conn, actors):
        count = original_import(conn, actors)

        conn.execute(
            """
            UPDATE threat_actors
            SET aliases = 'invalid-json'
            WHERE attack_id = 'G0001'
            """
        )

        return count

    monkeypatch.setattr(
        atomic_refresh,
        "import_threat_actors",
        corrupting_import,
    )

    with pytest.raises(
        RuntimeError,
        match="Invalid persisted aliases",
    ):
        atomic_refresh.execute_atomic_refresh(
            connection, prepared, metadata
        )

    assert count_rows(connection, "techniques") == 0
    assert count_rows(connection, "threat_actors") == 0
    assert count_rows(connection, "ingestion_runs") == 0
    assert connection.in_transaction is False


def test_refresh_verifies_persisted_relationship_content(
    connection, prepared, metadata
):
    """Verify relationship endpoints and evidence content."""

    import json

    atomic_refresh.execute_atomic_refresh(
        connection, prepared, metadata
    )

    row = connection.execute(
        """
        SELECT
            a.attack_id,
            t.attack_id,
            r.description,
            r.external_references,
            r.source
        FROM mitre_actor_technique_relationships AS r
        JOIN threat_actors AS a ON a.id = r.actor_id
        JOIN techniques AS t ON t.id = r.technique_id
        WHERE r.relationship_stix_id = 'relationship--test'
        """
    ).fetchone()

    relationship = prepared["relationships"][0]

    assert row[:3] == (
        relationship["actor_attack_id"],
        relationship["technique_attack_id"],
        relationship["description"],
    )

    assert json.loads(row[3]) == relationship["external_references"]
    assert row[4] == "MITRE ATT&CK"


def test_refresh_rolls_back_on_relationship_content_mismatch(
    connection, prepared, metadata, monkeypatch
):
    """Detect corruption despite matching STIX relationship IDs."""

    original_import = atomic_refresh.import_relationships

    def corrupting_import(conn, relationships):
        count = original_import(conn, relationships)

        conn.execute(
            """
            UPDATE mitre_actor_technique_relationships
            SET description = 'Corrupted relationship'
            WHERE relationship_stix_id = 'relationship--test'
            """
        )

        return count

    monkeypatch.setattr(
        atomic_refresh,
        "import_relationships",
        corrupting_import,
    )

    with pytest.raises(
        RuntimeError,
        match="Persisted MITRE relationships do not match",
    ):
        atomic_refresh.execute_atomic_refresh(
            connection, prepared, metadata
        )

    for table in (
        "techniques",
        "threat_actors",
        "mitre_actor_technique_relationships",
        "ingestion_runs",
    ):
        assert count_rows(connection, table) == 0

    assert connection.in_transaction is False


def test_refresh_rolls_back_on_invalid_external_references(
    connection, prepared, metadata, monkeypatch
):
    """Reject malformed JSON evidence references."""

    original_import = atomic_refresh.import_relationships

    def corrupting_import(conn, relationships):
        count = original_import(conn, relationships)

        conn.execute(
            """
            UPDATE mitre_actor_technique_relationships
            SET external_references = 'invalid-json'
            WHERE relationship_stix_id = 'relationship--test'
            """
        )

        return count

    monkeypatch.setattr(
        atomic_refresh,
        "import_relationships",
        corrupting_import,
    )

    with pytest.raises(
        RuntimeError,
        match="Invalid persisted external references",
    ):
        atomic_refresh.execute_atomic_refresh(
            connection, prepared, metadata
        )

    for table in (
        "techniques",
        "threat_actors",
        "mitre_actor_technique_relationships",
        "ingestion_runs",
    ):
        assert count_rows(connection, table) == 0

    assert connection.in_transaction is False