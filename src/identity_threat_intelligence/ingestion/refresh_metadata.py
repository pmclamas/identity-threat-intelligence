
"""Build ingestion metadata for a prepared ATT&CK refresh."""

import re
from pathlib import Path
from typing import Any

from identity_threat_intelligence.intelligence.report_provenance import (
    TAXONOMY_FILES,
    get_git_metadata,
)


def build_refresh_metadata(
    source_file: Path,
    source_sha256: str,
    prepared: dict[str, list[dict]],
    taxonomy_sha256: dict[str, str],
) -> dict[str, Any]:
    """Build refresh metadata without modifying project data.

    Source and taxonomy checksums must be calculated from the
    actual input snapshots by the caller.
    """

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

    if not all(
        valid_sha256(value)
        for value in taxonomy_sha256.values()
    ):
        raise ValueError("Invalid taxonomy SHA-256.")

    if not isinstance(source_file, Path) or not source_file.name:
        raise ValueError("Invalid source file.")

    required = ("techniques", "actors", "relationships")

    if any(
        key not in prepared or not isinstance(prepared[key], list)
        for key in required
    ):
        raise ValueError("Incomplete prepared refresh data.")

    git_metadata = get_git_metadata()

    return {
        "source_name": source_file.name,
        "source_sha256": source_sha256,
        "taxonomy_sha256": dict(taxonomy_sha256),
        "code_revision": git_metadata["revision"],
        "code_working_tree_dirty": (
            git_metadata["working_tree_dirty"]
        ),
        "technique_count": len(prepared["techniques"]),
        "actor_count": len(prepared["actors"]),
        "relationship_count": len(prepared["relationships"]),
    }