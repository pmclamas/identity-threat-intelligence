
"""Read-only SQLite connection management for CTI queries."""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from identity_threat_intelligence.database.database import DATABASE_FILE


@contextmanager
def open_readonly_connection(
    database_path: Path | None = None,
) -> Iterator[sqlite3.Connection]:
    """Open a read-only SQLite connection and always close it.

    The database must already exist. This helper never initializes
    the database or executes schema migrations.
    """

    path = DATABASE_FILE if database_path is None else Path(database_path)

    if not path.is_file():
        raise FileNotFoundError(f"CTI database not found: {path}")

    connection = sqlite3.connect(
        path.resolve().as_uri() + "?mode=ro",
        uri=True,
    )

    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only = ON")
        yield connection
    finally:
        connection.close()