
"""Persist validated ingestion metadata within a caller-owned transaction."""

import json
import re
import sqlite3
from typing import Any

from identity_threat_intelligence.intelligence.report_provenance import (
    TAXONOMY_FILES,
)


def record_successful_ingestion(
    connection: sqlite3.Connection,
    metadata: dict[str, Any],
) -> int:
    """Insert ingestion metadata without committing the transaction.

    The caller must commit only after the full refresh succeeds.
    """

    source_name = metadata["source_name"]
    source_sha256 = metadata["source_sha256"]
    taxonomy_sha256 = metadata["taxonomy_sha256"]
    code_revision = metadata["code_revision"]
    dirty = metadata["code_working_tree_dirty"]

    if not isinstance(source_name, str) or not source_name.strip():
        raise ValueError("Invalid source name.")

    def valid_sha256(value: Any) -> bool:
        return (
            isinstance(value, str)
            and re.fullmatch(r"[0-9a-fA-F]{64}", value) is not None
        )

    if not valid_sha256(source_sha256):
        raise ValueError("Invalid source SHA-256.")

    if not isinstance(taxonomy_sha256, dict):
        raise ValueError("Taxonomy checksums must be a dictionary.")

    if set(taxonomy_sha256) != set(TAXONOMY_FILES):
        raise ValueError("Unexpected taxonomy checksum files.")

    if not all(valid_sha256(value) for value in taxonomy_sha256.values()):
        raise ValueError("Invalid taxonomy SHA-256.")

    if code_revision is not None and not isinstance(code_revision, str):
        raise ValueError("Invalid Git revision.")

    if dirty is not None and not isinstance(dirty, bool):
        raise ValueError("Invalid working-tree status.")

    counts = {}

    for field in (
        "technique_count",
        "actor_count",
        "relationship_count",
    ):
        value = metadata[field]

        if type(value) is not int or value < 0:
            raise ValueError(f"Invalid {field}.")

        counts[field] = value

    cursor = connection.execute(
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
            source_name,
            source_sha256,
            json.dumps(taxonomy_sha256, sort_keys=True),
            code_revision,
            None if dirty is None else int(dirty),
            counts["technique_count"],
            counts["actor_count"],
            counts["relationship_count"],
        ),
    )

    record_id = cursor.lastrowid

    if record_id is None:
        raise RuntimeError("Failed to retrieve ingestion record ID.")

    return record_id