
"""Tests for transactional technique import."""

import sqlite3
from contextlib import closing

import pytest

from identity_threat_intelligence.database.database import (
    SCHEMA_FILE,
    import_techniques_from_records,
)


@pytest.fixture
def database_connection(tmp_path):
    """Create an isolated database with the base schema."""

    path = tmp_path / "techniques.db"

    with closing(sqlite3.connect(path)) as connection:
        connection.executescript(
            SCHEMA_FILE.read_text(encoding="utf-8")
        )
        connection.commit()

        yield connection


@pytest.fixture
def techniques():
    return [
        {
            "attack_id": "T1078",
            "name": "Valid Accounts",
            "description": "Test description",
            "tactics": "persistence",
            "url": "https://attack.mitre.org/techniques/T1078/",
            "is_subtechnique": False,
        },
        {
            "attack_id": "T1078.001",
            "name": "Default Accounts",
            "description": "Test subtechnique",
            "tactics": "persistence",
            "url": "https://attack.mitre.org/techniques/T1078/001/",
            "is_subtechnique": True,
        },
    ]


def test_import_techniques_from_records(
    database_connection,
    techniques,
):
    """Records are imported with correct SQLite boolean values."""

    with database_connection:
        imported = import_techniques_from_records(
            database_connection,
            techniques,
        )

    rows = database_connection.execute(
        """
        SELECT attack_id, is_subtechnique
        FROM techniques
        ORDER BY attack_id
        """
    ).fetchall()

    assert imported == 2
    assert rows == [
        ("T1078", 0),
        ("T1078.001", 1),
    ]


def test_import_preserves_ids_on_reexecution(
    database_connection,
    techniques,
):
    """Repeating an upsert must preserve internal identifiers."""

    with database_connection:
        import_techniques_from_records(
            database_connection,
            techniques,
        )

    original_rows = database_connection.execute(
        "SELECT attack_id, id FROM techniques ORDER BY attack_id"
    ).fetchall()

    techniques[0]["name"] = "Updated Valid Accounts"

    with database_connection:
        import_techniques_from_records(
            database_connection,
            techniques,
        )

    updated_rows = database_connection.execute(
        "SELECT attack_id, id FROM techniques ORDER BY attack_id"
    ).fetchall()

    assert updated_rows == original_rows

    assert database_connection.execute(
        "SELECT name FROM techniques WHERE attack_id = 'T1078'"
    ).fetchone()[0] == "Updated Valid Accounts"

    assert database_connection.execute(
        "SELECT COUNT(*) FROM techniques"
    ).fetchone()[0] == 2


def test_import_rollback_on_failure(
    database_connection,
    techniques,
):
    """A failed transaction must not retain partial updates."""

    invalid = [dict(item) for item in techniques]
    invalid[1]["attack_id"] = None

    with pytest.raises(sqlite3.IntegrityError):
        with database_connection:
            import_techniques_from_records(
                database_connection,
                invalid,
            )

    assert database_connection.execute(
        "SELECT COUNT(*) FROM techniques"
    ).fetchone()[0] == 0


def test_import_rejects_invalid_flag(
    database_connection,
    techniques,
):
    """Invalid boolean representations must be rejected."""

    techniques[0]["is_subtechnique"] = "invalid"

    with pytest.raises(ValueError):
        with database_connection:
            import_techniques_from_records(
                database_connection,
                techniques,
            )

    assert database_connection.execute(
        "SELECT COUNT(*) FROM techniques"
    ).fetchone()[0] == 0


def test_import_rejects_empty_dataset(database_connection):
    """An empty technique dataset must not be imported."""

    with pytest.raises(ValueError):
        import_techniques_from_records(
            database_connection,
            [],
        )