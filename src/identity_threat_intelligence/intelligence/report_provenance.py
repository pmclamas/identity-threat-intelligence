
"""Collect reproducibility metadata for intelligence reports."""

import json
import subprocess
from datetime import datetime, timezone
from typing import Any

from identity_threat_intelligence.database.database import (
    DATABASE_FILE,
)
from identity_threat_intelligence.ingestion.mitre_attack import (
    INPUT_FILE,
    PROJECT_ROOT,
)
from identity_threat_intelligence.ingestion.source_manifest import (
    MANIFEST_FILE,
    calculate_sha256,
)


TAXONOMY_FILES = (
    "identity_attack_categories.csv",
    "identity_technique_categories.csv",
    "identity_technique_selection.csv",
)


def get_git_metadata() -> dict[str, Any]:
    """Identify the current Git revision and working-tree state."""

    def run_git(*arguments: str) -> str | None:
        try:
            result = subprocess.run(
                ["git", "-C", str(PROJECT_ROOT), *arguments],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None

        if result.returncode != 0:
            return None

        return result.stdout.strip()

    revision = run_git("rev-parse", "HEAD")
    status = run_git("status", "--porcelain")

    return {
        "revision": revision,
        "working_tree_dirty": (
            bool(status) if status is not None else None
        ),
    }


def get_source_metadata() -> dict[str, Any]:
    """Identify the source file and check its saved manifest."""

    if not INPUT_FILE.is_file():
        raise FileNotFoundError(
            f"ATT&CK source dataset not found: {INPUT_FILE}"
        )

    actual_sha256 = calculate_sha256(INPUT_FILE)

    manifest = None

    if MANIFEST_FILE.is_file():
        with MANIFEST_FILE.open(
            "r", encoding="utf-8"
        ) as file:
            manifest = json.load(file)

        if not isinstance(manifest, dict):
            raise ValueError("Invalid source manifest structure.")

    if manifest is None:
        manifest_status = "missing"
    elif manifest.get("sha256") == actual_sha256:
        manifest_status = "matched"
    else:
        manifest_status = "mismatched"

    return {
        "name": INPUT_FILE.name,
        "sha256": actual_sha256,
        "manifest_status": manifest_status,
        "manifest_sha256": (
            manifest.get("sha256") if manifest else None
        ),
        "bundle_id_from_manifest": (
            manifest.get("bundle_id") if manifest else None
        ),
        "manifest_generated_at": (
            manifest.get("manifest_generated_at")
            if manifest else None
        ),
    }


def get_taxonomy_metadata() -> dict[str, str]:
    """Calculate content hashes for taxonomy reference files."""

    directory = PROJECT_ROOT / "data" / "reference"

    hashes = {}

    for filename in TAXONOMY_FILES:
        path = directory / filename

        if not path.is_file():
            raise FileNotFoundError(
                f"Taxonomy reference file not found: {path}"
            )

        hashes[filename] = calculate_sha256(path)

    return hashes


def generate_report_provenance(
    cooccurrence_limit: int = 10,
    similarity_limit: int = 10,
    min_shared: int = 2,
) -> dict[str, Any]:
    """Build provenance metadata without changing project data."""

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_dataset": get_source_metadata(),
        "taxonomy_sha256": get_taxonomy_metadata(),
        "database": {
            "name": DATABASE_FILE.name,
            "exists": DATABASE_FILE.is_file(),
            "source_lineage_verified": False,
            "lineage_status": "not_recorded",
        },
        "code": get_git_metadata(),
        "generation_parameters": {
            "cooccurrence_limit": cooccurrence_limit,
            "similarity_limit": similarity_limit,
            "min_shared": min_shared,
        },
    }


def main() -> None:
    """Display current provenance metadata."""

    provenance = generate_report_provenance()

    print(
        json.dumps(
            provenance,
            indent=2,
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()