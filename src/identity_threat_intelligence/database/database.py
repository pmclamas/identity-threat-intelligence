"""Database initialization and MITRE ATT&CK technique import."""

import csv
import sqlite3
from pathlib import Path
from contextlib import closing

PROJECT_ROOT = Path(__file__).resolve().parents[3]

DATABASE_FILE = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "identity_threat_intelligence.db"
)

SCHEMA_FILE = Path(__file__).with_name("schema.sql")

TECHNIQUES_CSV = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "identity_techniques.csv"
)


def get_connection() -> sqlite3.Connection:
    """Create a SQLite connection with foreign-key enforcement enabled."""
    DATABASE_FILE.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_FILE)
    try:
        connection.execute("PRAGMA foreign_keys = ON")
    except BaseException:
        connection.close()
        raise

    return connection


def initialize_database() -> None:
    """Create the database schema if it does not already exist."""
    if not SCHEMA_FILE.exists():
        raise FileNotFoundError(f"SQL schema not found: {SCHEMA_FILE}")

    schema = SCHEMA_FILE.read_text(encoding="utf-8")

    with closing(get_connection()) as connection:
        with connection:
            connection.executescript(schema)

    print(f"Database initialized: {DATABASE_FILE}")


def import_techniques_from_records(
    connection: sqlite3.Connection,
    techniques: list[dict],
) -> int:
    """Upsert normalized techniques using a caller-owned connection.

    This function does not commit or close the connection.
    """

    if not techniques:
        raise ValueError("The technique dataset is empty.")

    imported = 0

    for technique in techniques:
        flag = technique["is_subtechnique"]

        if type(flag) is bool:
            is_subtechnique = int(flag)
        elif isinstance(flag, str) and flag.lower() in (
            "true",
            "false",
        ):
            is_subtechnique = int(flag.lower() == "true")
        else:
            raise ValueError(
                "Invalid sub-technique flag for "
                f"{technique['attack_id']}"
            )

        connection.execute(
            """
            INSERT INTO techniques (
                attack_id,
                name,
                description,
                tactics,
                url,
                is_subtechnique
            )
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(attack_id) DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                tactics = excluded.tactics,
                url = excluded.url,
                is_subtechnique = excluded.is_subtechnique
            """,
            (
                technique["attack_id"],
                technique["name"],
                technique["description"],
                technique["tactics"],
                technique["url"],
                is_subtechnique,
            ),
        )

        imported += 1

    return imported


def import_techniques() -> int:
    """Import normalized ATT&CK techniques from the generated CSV."""

    if not TECHNIQUES_CSV.exists():
        raise FileNotFoundError(
            f"Technique dataset not found: {TECHNIQUES_CSV}\n"
            "Run the MITRE ATT&CK ingestion module first."
        )

    with TECHNIQUES_CSV.open(
        "r", encoding="utf-8", newline=""
    ) as file:
        techniques = list(csv.DictReader(file))

    if not techniques:
        raise ValueError("The technique CSV contains no records.")

    with closing(get_connection()) as connection, connection:
        imported = import_techniques_from_records(
            connection,
            techniques,
        )

    print(f"Techniques imported or updated: {imported}")

    return imported


def main() -> None:
    """Initialize the database and import the ATT&CK dataset."""
    initialize_database()
    import_techniques()


if __name__ == "__main__":
    main()
