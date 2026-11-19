"""Manage SQLite database schema migrations."""

import sqlite3
from pathlib import Path
from contextlib import closing

from identity_threat_intelligence.database.database import (
    DATABASE_FILE,
)


MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


def initialize_migration_tracking(connection: sqlite3.Connection) -> None:
    """Create the migration tracking table if necessary."""

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )


def get_applied_migrations(
    connection: sqlite3.Connection,
) -> set[str]:
    """Return the set of previously applied migrations."""

    rows = connection.execute(
        "SELECT version FROM schema_migrations"
    ).fetchall()

    return {row[0] for row in rows}


def apply_migrations() -> None:
    """Apply pending SQL migrations in filename order."""

    if not DATABASE_FILE.is_file():
        raise FileNotFoundError(
            f"Database not found: {DATABASE_FILE}"
        )

    with closing(sqlite3.connect(DATABASE_FILE)) as connection:

        connection.execute("PRAGMA foreign_keys = ON")

        initialize_migration_tracking(connection)
        connection.commit()

        applied = get_applied_migrations(connection)

        migration_files = sorted(
            MIGRATIONS_DIR.glob("*.sql")
        )

        for migration_file in migration_files:

            version = migration_file.stem

            if version in applied:
                print(f"SKIP: {version}")
                continue

            print(f"APPLY: {version}")

            sql = migration_file.read_text(
                encoding="utf-8"
            )

            # executescript() may commit a pending transaction
            # before executing. Explicitly wrap the migration
            # statements in a transaction.
            script = (
                "BEGIN IMMEDIATE;\n"
                + sql
                + "\n"
                + "INSERT INTO schema_migrations (version) "
                + "VALUES ('"
                + version.replace("'", "''")
                + "');\n"
                + "COMMIT;"
            )

            try:
                connection.executescript(script)

            except sqlite3.Error:
                if connection.in_transaction:
                    connection.rollback()
                raise

            print(f"DONE: {version}")

    print("Database migrations completed.")


def main() -> None:
    """Run database migrations."""

    apply_migrations()


if __name__ == "__main__":
    main()
