"""Integration test for a fresh, isolated pipeline database."""

import hashlib
import importlib
import sqlite3

from identity_threat_intelligence.database import database
from identity_threat_intelligence.database import migrate
from identity_threat_intelligence.enrichment import persistence


def file_sha256(path):
    """Calculate the checksum of an existing file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def get_database_counts(path):
    """Read entity counts and integrity results from SQLite."""
    with sqlite3.connect(path) as connection:
        counts = {
            table: connection.execute(
                f"SELECT COUNT(*) FROM {table}"
            ).fetchone()[0]
            for table in (
                "techniques",
                "threat_actors",
                "mitre_actor_technique_relationships",
                "schema_migrations",
            )
        }

        counts["integrity"] = connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

        counts["foreign_keys"] = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

    return counts


def test_fresh_database_pipeline(tmp_path, monkeypatch):
    """Initialize and rerun the pipeline without touching production data."""

    pipeline = importlib.import_module(
        "identity_threat_intelligence.pipeline"
    )

    temporary_db = tmp_path / "identity_test.db"
    temporary_csv = tmp_path / "identity_techniques.csv"

    production_db = database.DATABASE_FILE
    production_csv = database.TECHNIQUES_CSV

    assert pipeline.INPUT_FILE.is_file(), (
        "The local ATT&CK STIX source is required for this test."
    )

    original_db_hash = (
        file_sha256(production_db)
        if production_db.exists()
        else None
    )

    original_csv_hash = (
        file_sha256(production_csv)
        if production_csv.exists()
        else None
    )

    # Redirect every identified database write path.
    monkeypatch.setattr(
        database, "DATABASE_FILE", temporary_db
    )
    monkeypatch.setattr(
        migrate, "DATABASE_FILE", temporary_db
    )
    monkeypatch.setattr(
        persistence, "DATABASE_FILE", temporary_db
    )
    monkeypatch.setattr(
        pipeline, "DATABASE_FILE", temporary_db
    )

    # Redirect the generated CSV and subsequent import.
    monkeypatch.setattr(
        database, "TECHNIQUES_CSV", temporary_csv
    )
    monkeypatch.setattr(
        pipeline, "OUTPUT_FILE", temporary_csv
    )

    assert not temporary_db.exists()
    assert not temporary_csv.exists()

    # First execution: fresh initialization.
    pipeline.run_pipeline()

    assert temporary_db.is_file()
    assert temporary_csv.is_file()

    first_counts = get_database_counts(temporary_db)

    assert first_counts["techniques"] == 29
    assert first_counts["threat_actors"] == 89
    assert (
        first_counts["mitre_actor_technique_relationships"]
        == 224
    )
    assert first_counts["schema_migrations"] > 0
    assert first_counts["integrity"] == "ok"
    assert first_counts["foreign_keys"] == []

    # Second execution: check repeatability/idempotence.
    pipeline.run_pipeline()

    second_counts = get_database_counts(temporary_db)

    assert second_counts == first_counts

    # Verify that existing project artifacts were not changed.
    if original_db_hash is None:
        assert not production_db.exists()
    else:
        assert file_sha256(production_db) == original_db_hash

    if original_csv_hash is None:
        assert not production_csv.exists()
    else:
        assert file_sha256(production_csv) == original_csv_hash
 
