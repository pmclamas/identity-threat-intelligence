
"""Safety tests for the new transactional refresh entry point."""

import sqlite3
from contextlib import closing

import pytest

from identity_threat_intelligence import pipeline


@pytest.fixture(autouse=True)
def isolate_csv_output(tmp_path, monkeypatch):
    """Prevent pipeline tests from publishing to the real CSV."""

    monkeypatch.setattr(
        pipeline,
        "OUTPUT_FILE",
        tmp_path / "identity_techniques.csv",
        raising=False,
    )


def test_preparation_failure_does_not_open_database(monkeypatch):
    """Invalid inputs must fail before obtaining a DB connection."""

    def broken_preparation():
        raise ValueError("Invalid STIX input")

    def unexpected_connection():
        raise AssertionError("Database connection was opened.")

    monkeypatch.setattr(
        pipeline,
        "prepare_refresh_inputs",
        broken_preparation,
    )
    monkeypatch.setattr(
        pipeline,
        "get_connection",
        unexpected_connection,
    )

    with pytest.raises(ValueError, match="Invalid STIX input"):
        pipeline.run_refresh_pipeline()


def test_missing_database_blocks_refresh(tmp_path, monkeypatch):
    """Refresh must not create a database implicitly."""

    missing_database = tmp_path / "missing.db"

    monkeypatch.setattr(
        pipeline,
        "DATABASE_FILE",
        missing_database,
    )
    monkeypatch.setattr(
        pipeline,
        "prepare_refresh_inputs",
        lambda: ({}, {}),
    )
    monkeypatch.setattr(
        pipeline,
        "get_connection",
        lambda: pytest.fail("Connection must not be opened."),
    )

    with pytest.raises(
        FileNotFoundError,
        match="Refresh database not found",
    ):
        pipeline.run_refresh_pipeline()

    assert not missing_database.exists()


def test_refresh_delegates_to_atomic_transaction(
    tmp_path, monkeypatch
):
    """The entry point passes prepared data to atomic refresh."""

    database_file = tmp_path / "refresh.db"
    connection = sqlite3.connect(database_file)

    prepared = {
        "techniques": [{"attack_id": "T1078"}],
        "actors": [{"attack_id": "G0001"}],
        "relationships": [
            {"relationship_stix_id": "relationship--test"}
        ],
    }

    metadata = {
        "technique_count": 1,
        "actor_count": 1,
        "relationship_count": 1,
    }

    received = {}

    monkeypatch.setattr(
        pipeline,
        "DATABASE_FILE",
        database_file,
    )
    monkeypatch.setattr(
        pipeline,
        "prepare_refresh_inputs",
        lambda: (prepared, metadata),
    )
    monkeypatch.setattr(
        pipeline,
        "get_connection",
        lambda: connection,
    )

    def fake_atomic_refresh(conn, data, lineage):
        received["connection"] = conn
        received["prepared"] = data
        received["metadata"] = lineage
        return 42

    monkeypatch.setattr(
        pipeline,
        "execute_atomic_refresh",
        fake_atomic_refresh,
    )

    ingestion_id = pipeline.run_refresh_pipeline()

    assert ingestion_id == 42
    assert received["connection"] is connection
    assert received["prepared"] is prepared
    assert received["metadata"] is metadata

    # The pipeline must close its connection after the refresh.
    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("SELECT 1")


def test_main_pipeline_uses_transactional_refresh(monkeypatch):
    """The main pipeline must delegate to the atomic refresh entry point."""

    calls = []

    def fake_refresh():
        calls.append("refresh")
        return 42

    monkeypatch.setattr(
        pipeline,
        "run_refresh_pipeline",
        fake_refresh,
    )

    result = pipeline.run_pipeline()

    assert calls == ["refresh"]
    assert result is None


def test_main_pipeline_propagates_refresh_failure(monkeypatch):
    """A failed refresh must not be reported as successful."""

    def broken_refresh():
        raise RuntimeError("Simulated refresh failure")

    monkeypatch.setattr(
        pipeline,
        "run_refresh_pipeline",
        broken_refresh,
    )

    with pytest.raises(
        RuntimeError,
        match="Simulated refresh failure",
    ):
        pipeline.run_pipeline()


def test_atomic_refresh_failure_preserves_existing_csv(
    tmp_path, monkeypatch
):
    """An SQLite refresh failure must not publish the staged CSV."""

    database_file = tmp_path / "refresh.db"
    database_file.touch()

    output_file = tmp_path / "identity_techniques.csv"
    output_file.write_text("original-content", encoding="utf-8")

    prepared = {
        "techniques": [{"attack_id": "T1078"}],
        "actors": [],
        "relationships": [],
    }
    metadata = {
        "technique_count": 1,
        "actor_count": 0,
        "relationship_count": 0,
    }

    monkeypatch.setattr(pipeline, "DATABASE_FILE", database_file)
    monkeypatch.setattr(pipeline, "OUTPUT_FILE", output_file)
    monkeypatch.setattr(
        pipeline,
        "prepare_refresh_inputs",
        lambda: (prepared, metadata),
    )
    monkeypatch.setattr(
        pipeline,
        "get_connection",
        lambda: sqlite3.connect(database_file),
    )

    def failed_refresh(connection, data, lineage):
        raise RuntimeError("Simulated SQLite failure")

    monkeypatch.setattr(
        pipeline,
        "execute_atomic_refresh",
        failed_refresh,
    )

    with pytest.raises(
        RuntimeError,
        match="Simulated SQLite failure",
    ):
        pipeline.run_refresh_pipeline()

    assert output_file.read_text(
        encoding="utf-8"
    ) == "original-content"

    assert list(tmp_path.glob("*.tmp")) == []


def test_csv_failure_reports_committed_database(
    tmp_path, monkeypatch
):
    """A post-commit CSV failure must be reported without hiding commit."""

    database_file = tmp_path / "refresh.db"

    with closing(sqlite3.connect(database_file)) as connection, connection:
        connection.execute(
            "CREATE TABLE refresh_marker (id INTEGER PRIMARY KEY)"
        )

    output_file = tmp_path / "identity_techniques.csv"
    output_file.write_text("original-content", encoding="utf-8")

    prepared = {
        "techniques": [{"attack_id": "T1078"}],
        "actors": [],
        "relationships": [],
    }
    metadata = {
        "technique_count": 1,
        "actor_count": 0,
        "relationship_count": 0,
    }

    monkeypatch.setattr(pipeline, "DATABASE_FILE", database_file)
    monkeypatch.setattr(pipeline, "OUTPUT_FILE", output_file)
    monkeypatch.setattr(
        pipeline,
        "prepare_refresh_inputs",
        lambda: (prepared, metadata),
    )
    monkeypatch.setattr(
        pipeline,
        "get_connection",
        lambda: sqlite3.connect(database_file),
    )

    def committed_refresh(connection, data, lineage):
        connection.execute(
            "INSERT INTO refresh_marker (id) VALUES (1)"
        )
        connection.commit()
        return 42

    def failed_publication(staged, destination):
        raise OSError("Simulated publication failure")

    monkeypatch.setattr(
        pipeline,
        "execute_atomic_refresh",
        committed_refresh,
    )
    monkeypatch.setattr(
        pipeline,
        "publish_staged_csv",
        failed_publication,
    )

    with pytest.raises(
        RuntimeError,
        match="SQLite refresh committed successfully",
    ):
        pipeline.run_refresh_pipeline()

    with closing(sqlite3.connect(database_file)) as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM refresh_marker"
        ).fetchone()[0] == 1

    assert output_file.read_text(
        encoding="utf-8"
    ) == "original-content"

    assert list(tmp_path.glob("*.tmp")) == []
