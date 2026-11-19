
"""Tests for read-only SQLite connection management."""

import sqlite3
from contextlib import closing

import pytest

from identity_threat_intelligence.database.readonly import (
    open_readonly_connection,
)


@pytest.fixture
def temporary_database(tmp_path):
    """Create an isolated SQLite database for read-only tests."""

    database_path = tmp_path / "test_cti.db"

    with closing(sqlite3.connect(database_path)) as connection, connection:
        connection.execute(
            """
            CREATE TABLE sample (
                id INTEGER PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        connection.execute(
            "INSERT INTO sample (value) VALUES (?)",
            ("test-value",),
        )

    return database_path


def test_readonly_connection_can_query(temporary_database):
    """Existing records must be accessible."""

    with open_readonly_connection(
        temporary_database
    ) as connection:
        result = connection.execute(
            "SELECT value FROM sample WHERE id = 1"
        ).fetchone()

    assert result["value"] == "test-value"


def test_readonly_connection_enforces_query_only(temporary_database):
    """The SQLite query_only setting must be enabled."""

    with open_readonly_connection(
        temporary_database
    ) as connection:
        query_only = connection.execute(
            "PRAGMA query_only"
        ).fetchone()[0]

    assert query_only == 1


def test_readonly_connection_rejects_writes(temporary_database):
    """Write attempts must be rejected."""

    with open_readonly_connection(
        temporary_database
    ) as connection:
        with pytest.raises(
            sqlite3.OperationalError,
            match="readonly",
        ):
            connection.execute(
                "INSERT INTO sample (value) VALUES (?)",
                ("unexpected-value",),
            )

    with closing(sqlite3.connect(temporary_database)) as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM sample"
        ).fetchone()[0]

    assert count == 1


def test_readonly_connection_rejects_missing_database(tmp_path):
    """Opening a missing database must not create it."""

    database_path = tmp_path / "missing.db"

    with pytest.raises(
        FileNotFoundError,
        match="CTI database not found",
    ):
        with open_readonly_connection(database_path):
            pass

    assert not database_path.exists()


def test_readonly_connection_closes_after_success(temporary_database):
    """The connection must close after a normal context exit."""

    with open_readonly_connection(
        temporary_database
    ) as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM sample"
        ).fetchone()[0] == 1

    with pytest.raises(
        sqlite3.ProgrammingError,
        match="closed",
    ):
        connection.execute("SELECT 1")


def test_readonly_connection_closes_after_exception(temporary_database):
    """The connection must close even when the caller raises."""

    connection = None

    with pytest.raises(
        RuntimeError,
        match="simulated failure",
    ):
        with open_readonly_connection(
            temporary_database
        ) as connection:
            raise RuntimeError("simulated failure")

    assert connection is not None

    with pytest.raises(
        sqlite3.ProgrammingError,
        match="closed",
    ):
        connection.execute("SELECT 1")
