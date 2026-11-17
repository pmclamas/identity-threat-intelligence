
"""Test the ingestion provenance migration using isolated SQLite files."""

import sqlite3
from contextlib import closing

import pytest

from identity_threat_intelligence.database import database, migrate


@pytest.fixture
def migrated_database(tmp_path, monkeypatch):
    """Create and migrate a temporary database only."""

    temporary_db = tmp_path / "ingestion_provenance_test.db"

    # Initialize the existing base schema in isolation.
    schema = database.SCHEMA_FILE.read_text(encoding="utf-8")

    with closing(sqlite3.connect(temporary_db)) as connection:
        connection.executescript(schema)
        connection.commit()

    # Redirect migrations away from the production database.
    monkeypatch.setattr(
        migrate,
        "DATABASE_FILE",
        temporary_db,
    )

    migrate.apply_migrations()

    return temporary_db


def test_ingestion_provenance_migration_is_idempotent(
    migrated_database,
):
    """The new table must exist and migrations must run only once."""

    with closing(sqlite3.connect(migrated_database)) as connection:
        columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(ingestion_runs)"
            )
        }

        expected_columns = {
            "id",
            "completed_at",
            "source_name",
            "source_sha256",
            "taxonomy_sha256",
            "code_revision",
            "code_working_tree_dirty",
            "technique_count",
            "actor_count",
            "relationship_count",
        }

        assert columns == expected_columns

        versions_before = {
            row[0]
            for row in connection.execute(
                "SELECT version FROM schema_migrations"
            )
        }

        assert versions_before == {
            "001_mitre_enrichment",
            "002_ingestion_provenance",
        }

        assert connection.execute(
            "SELECT COUNT(*) FROM ingestion_runs"
        ).fetchone()[0] == 0

    # Running migrations again must not reapply them.
    migrate.apply_migrations()

    with closing(sqlite3.connect(migrated_database)) as connection:
        versions_after = {
            row[0]
            for row in connection.execute(
                "SELECT version FROM schema_migrations"
            )
        }

        assert versions_after == versions_before

        assert connection.execute(
            "SELECT COUNT(*) FROM ingestion_runs"
        ).fetchone()[0] == 0

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []


@pytest.mark.parametrize(
    "source_hash,dirty,technique_count",
    [
        ("invalid-hash", 0, 29),
        ("a" * 64, 2, 29),
        ("a" * 64, 0, -1),
    ],
)
def test_ingestion_provenance_constraints(
    migrated_database,
    source_hash,
    dirty,
    technique_count,
):
    """Reject invalid metadata values using SQLite constraints."""

    with closing(sqlite3.connect(migrated_database)) as connection:
        with pytest.raises(sqlite3.IntegrityError):
            with connection:
                connection.execute(
                    """
                    INSERT INTO ingestion_runs (
                        source_name,
                        source_sha256,
                        taxonomy_sha256,
                        code_revision,
                        code_working_tree_dirty,
                        technique_count,
                        actor_count,
                        relationship_count
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "enterprise-attack.json",
                        source_hash,
                        '{"identity_attack_categories.csv": "test"}',
                        None,
                        dirty,
                        technique_count,
                        89,
                        224,
                    ),
                )

        assert connection.execute(
            "SELECT COUNT(*) FROM ingestion_runs"
        ).fetchone()[0] == 0