
"""Tests for transactional ingestion provenance persistence."""

from copy import deepcopy
import json
import sqlite3
from contextlib import closing

import pytest

from identity_threat_intelligence.database.migrate import MIGRATIONS_DIR
from identity_threat_intelligence.ingestion.ingestion_provenance import (
    record_successful_ingestion,
)
from identity_threat_intelligence.intelligence.report_provenance import (
    TAXONOMY_FILES,
)


@pytest.fixture
def connection(tmp_path):
    """Create a temporary database with the provenance table."""

    database_path = tmp_path / "provenance.db"

    with closing(sqlite3.connect(database_path)) as conn:
        migration = (
            MIGRATIONS_DIR / "002_ingestion_provenance.sql"
        ).read_text(encoding="utf-8")

        conn.executescript(migration)
        conn.commit()

        yield conn


@pytest.fixture
def metadata():
    """Return valid synthetic metadata."""

    return {
        "source_name": "enterprise-attack.json",
        "source_sha256": "a" * 64,
        "taxonomy_sha256": {
            filename: "b" * 64 for filename in TAXONOMY_FILES
        },
        "code_revision": None,
        "code_working_tree_dirty": False,
        "technique_count": 29,
        "actor_count": 89,
        "relationship_count": 224,
    }


def test_successful_ingestion_record(connection, metadata):
    """Store validated metadata after the caller commits."""

    with connection:
        record_id = record_successful_ingestion(
            connection,
            metadata,
        )

    row = connection.execute(
        """
        SELECT source_name, source_sha256, taxonomy_sha256,
               technique_count, actor_count, relationship_count
        FROM ingestion_runs
        WHERE id = ?
        """,
        (record_id,),
    ).fetchone()

    assert row[0] == "enterprise-attack.json"
    assert row[1] == "a" * 64
    assert json.loads(row[2]) == metadata["taxonomy_sha256"]
    assert row[3:] == (29, 89, 224)


def test_ingestion_record_rolls_back(connection, metadata):
    """The caller can roll back the inserted history record."""

    with pytest.raises(RuntimeError):
        with connection:
            record_successful_ingestion(connection, metadata)
            raise RuntimeError("Simulated refresh failure")

    count = connection.execute(
        "SELECT COUNT(*) FROM ingestion_runs"
    ).fetchone()[0]

    assert count == 0


@pytest.mark.parametrize(
    "field,invalid_value",
    [
        ("source_sha256", "invalid"),
        ("technique_count", -1),
        ("actor_count", True),
        ("code_working_tree_dirty", 2),
    ],
)
def test_invalid_metadata_rejected(
    connection,
    metadata,
    field,
    invalid_value,
):
    """Invalid metadata must never be persisted."""

    invalid = deepcopy(metadata)
    invalid[field] = invalid_value

    with pytest.raises(ValueError):
        record_successful_ingestion(connection, invalid)

    count = connection.execute(
        "SELECT COUNT(*) FROM ingestion_runs"
    ).fetchone()[0]

    assert count == 0


def test_invalid_taxonomy_hash_rejected(connection, metadata):
    """All expected taxonomy hashes must be valid."""

    metadata["taxonomy_sha256"][TAXONOMY_FILES[0]] = "invalid"

    with pytest.raises(ValueError):
        record_successful_ingestion(connection, metadata)