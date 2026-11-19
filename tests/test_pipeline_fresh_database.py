"""Integration test for a fresh, isolated pipeline database."""

import csv

import pytest

import hashlib
import importlib
import sqlite3

from identity_threat_intelligence.database import database
from identity_threat_intelligence.database import migrate
from identity_threat_intelligence.enrichment import persistence
from identity_threat_intelligence.ingestion.mitre_attack import INPUT_FILE
from contextlib import closing


def file_sha256(path):
    """Calculate the checksum of an existing file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def get_database_counts(path):
    """Read entity counts and integrity results from SQLite."""
    with closing(sqlite3.connect(path)) as connection:
        counts = {
            table: connection.execute(
                f"SELECT COUNT(*) FROM {table}"
            ).fetchone()[0]
            for table in (
                "techniques",
                "threat_actors",
                "mitre_actor_technique_relationships",
                "schema_migrations",
                "ingestion_runs",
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
    """Refresh an isolated, migrated database without touching production."""

    pipeline = importlib.import_module(
        "identity_threat_intelligence.pipeline"
    )

    temporary_db = tmp_path / "identity_test.db"
    temporary_csv = tmp_path / "identity_techniques.csv"

    production_db = database.DATABASE_FILE
    production_csv = database.TECHNIQUES_CSV

    assert INPUT_FILE.is_file(), (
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

    # Redirect database operations to an isolated temporary path.
    monkeypatch.setattr(
        database, "DATABASE_FILE", temporary_db
    )
    monkeypatch.setattr(
        migrate, "DATABASE_FILE", temporary_db
    )
    monkeypatch.setattr(
        pipeline, "DATABASE_FILE", temporary_db
    )
    monkeypatch.setattr(
        pipeline, "OUTPUT_FILE", temporary_csv, raising=False,
    )

    assert not temporary_db.exists()

    # Bootstrap is deliberately separate from the refresh.
    database.initialize_database()
    migrate.apply_migrations()

    assert temporary_db.is_file()

    initial_counts = get_database_counts(temporary_db)

    assert initial_counts["techniques"] == 0
    assert initial_counts["threat_actors"] == 0
    assert initial_counts[
        "mitre_actor_technique_relationships"
    ] == 0
    assert initial_counts["ingestion_runs"] == 0
    assert initial_counts["schema_migrations"] == 2

    # First execution: transactional ingestion.
    pipeline.run_pipeline()

    assert temporary_csv.is_file()
    assert temporary_csv != production_csv

    first_counts = get_database_counts(temporary_db)

    assert first_counts["techniques"] == 29
    assert first_counts["threat_actors"] == 89
    assert first_counts[
        "mitre_actor_technique_relationships"
    ] == 224

    assert first_counts["schema_migrations"] == 2
    assert first_counts["ingestion_runs"] == 1
    assert first_counts["integrity"] == "ok"
    assert first_counts["foreign_keys"] == []

    # Second execution: entities must remain idempotent.
    pipeline.run_pipeline()

    assert temporary_csv.is_file()

    second_counts = get_database_counts(temporary_db)

    for table in (
        "techniques",
        "threat_actors",
        "mitre_actor_technique_relationships",
        "schema_migrations",
    ):
        assert second_counts[table] == first_counts[table]

    assert second_counts["ingestion_runs"] == 2
    assert second_counts["integrity"] == "ok"
    assert second_counts["foreign_keys"] == []

    # Existing production artifacts must remain unchanged.
    if original_db_hash is None:
        assert not production_db.exists()
    else:
        assert file_sha256(production_db) == original_db_hash

    if original_csv_hash is None:
        assert not production_csv.exists()
    else:
        assert file_sha256(production_csv) == original_csv_hash


def test_pipeline_recovers_after_csv_publication_failure(
    tmp_path, monkeypatch
):
    """A rerun must recover CSV publication after a committed refresh."""

    pipeline = importlib.import_module(
        "identity_threat_intelligence.pipeline"
    )

    temporary_db = tmp_path / "recovery.db"
    temporary_csv = tmp_path / "identity_techniques.csv"

    temporary_csv.write_text(
        "previous-version",
        encoding="utf-8",
    )

    # Ensure every database and CSV write uses temporary paths.
    monkeypatch.setattr(
        database, "DATABASE_FILE", temporary_db
    )
    monkeypatch.setattr(
        migrate, "DATABASE_FILE", temporary_db
    )
    monkeypatch.setattr(
        pipeline, "DATABASE_FILE", temporary_db
    )
    monkeypatch.setattr(
        pipeline, "OUTPUT_FILE", temporary_csv
    )

    database.initialize_database()
    migrate.apply_migrations()

    original_publish = pipeline.publish_staged_csv
    publication_attempts = 0

    def fail_once(staged, destination):
        nonlocal publication_attempts
        publication_attempts += 1

        if publication_attempts == 1:
            raise OSError("Simulated publication failure")

        return original_publish(staged, destination)

    monkeypatch.setattr(
        pipeline,
        "publish_staged_csv",
        fail_once,
    )

    # First execution commits SQLite but fails to publish CSV.
    with pytest.raises(
        RuntimeError,
        match="CSV publication failed",
    ):
        pipeline.run_pipeline()

    first_counts = get_database_counts(temporary_db)

    assert first_counts["techniques"] == 29
    assert first_counts["threat_actors"] == 89
    assert first_counts[
        "mitre_actor_technique_relationships"
    ] == 224
    assert first_counts["ingestion_runs"] == 1

    assert temporary_csv.read_text(
        encoding="utf-8"
    ) == "previous-version"

    assert list(tmp_path.glob("*.tmp")) == []

    # Second execution should refresh idempotently and publish.
    pipeline.run_pipeline()

    second_counts = get_database_counts(temporary_db)

    for table in (
        "techniques",
        "threat_actors",
        "mitre_actor_technique_relationships",
        "schema_migrations",
    ):
        assert second_counts[table] == first_counts[table]

    assert second_counts["ingestion_runs"] == 2
    assert second_counts["integrity"] == "ok"
    assert second_counts["foreign_keys"] == []

    with temporary_csv.open(
        "r",
        encoding="utf-8",
        newline="",
    ) as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 29

    with closing(sqlite3.connect(temporary_db)) as connection:
        database_technique_ids = {
            row[0]
            for row in connection.execute(
                "SELECT attack_id FROM techniques"
            ).fetchall()
        }

    csv_technique_ids = {
        row["attack_id"]
        for row in rows
    }

    assert csv_technique_ids == database_technique_ids

    assert publication_attempts == 2
    assert list(tmp_path.glob("*.tmp")) == []