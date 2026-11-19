"""Data quality tests for the normalized identity technique dataset."""

import csv
import sqlite3
from contextlib import closing

from identity_threat_intelligence.database.database import DATABASE_FILE

from identity_threat_intelligence.ingestion.mitre_attack import (
    OUTPUT_FILE,
)

from identity_threat_intelligence.ingestion.technique_selection import (
    load_technique_selection,
)


def load_processed_techniques():
    """Load the normalized technique CSV."""

    with OUTPUT_FILE.open(
        "r",
        encoding="utf-8",
        newline="",
    ) as file:

        return list(csv.DictReader(file))


def test_processed_dataset_exists():
    """The normalized CSV must exist."""

    assert OUTPUT_FILE.is_file()


def test_processed_dataset_matches_selection():
    """Processed technique IDs must match the curated catalog."""

    techniques = load_processed_techniques()

    selected_ids = set(load_technique_selection())

    processed_ids = {
        technique["attack_id"]
        for technique in techniques
    }

    assert processed_ids == selected_ids


def test_processed_dataset_has_no_duplicates():
    """Processed techniques must have unique ATT&CK IDs."""

    techniques = load_processed_techniques()

    attack_ids = [
        technique["attack_id"]
        for technique in techniques
    ]

    assert len(attack_ids) == len(set(attack_ids))


def test_processed_dataset_has_required_values():
    """Every processed technique must contain essential information."""

    techniques = load_processed_techniques()

    for technique in techniques:

        assert technique["attack_id"]

        assert technique["name"]

        assert technique["description"]

        assert technique["url"]


def test_database_matches_processed_dataset():
    """SQLite technique IDs must match the normalized CSV."""

    techniques = load_processed_techniques()

    csv_ids = {
        technique["attack_id"]
        for technique in techniques
    }

    with closing(sqlite3.connect(DATABASE_FILE)) as connection:

        rows = connection.execute(
            "SELECT attack_id FROM techniques"
        ).fetchall()

    database_ids = {
        row[0]
        for row in rows
    }

    assert database_ids == csv_ids
