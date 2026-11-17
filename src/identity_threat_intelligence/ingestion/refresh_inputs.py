
"""Prepare consistent inputs and provenance for an ATT&CK refresh."""

import hashlib
from pathlib import Path
from typing import Any

from identity_threat_intelligence.ingestion.mitre_attack import (
    INPUT_FILE,
    PROJECT_ROOT,
)
from identity_threat_intelligence.ingestion.technique_selection import (
    SELECTION_FILE,
    load_technique_selection_snapshot,
)
from identity_threat_intelligence.ingestion.refresh_source import (
    load_source_snapshot,
)
from identity_threat_intelligence.ingestion.refresh_preparation import (
    prepare_refresh_data,
)
from identity_threat_intelligence.ingestion.refresh_metadata import (
    build_refresh_metadata,
)
from identity_threat_intelligence.intelligence.report_provenance import (
    TAXONOMY_FILES,
)


def prepare_refresh_inputs(
    source_file: Path = INPUT_FILE,
    selection_file: Path = SELECTION_FILE,
    reference_dir: Path = PROJECT_ROOT / "data" / "reference",
) -> tuple[dict[str, list[dict]], dict[str, Any]]:
    """Prepare refresh records and metadata without modifying SQLite."""

    # STIX content and checksum come from the same bytes.
    bundle, source_sha256 = load_source_snapshot(source_file)

    # The actual selection and checksum share one snapshot.
    selection, selection_sha256 = (
        load_technique_selection_snapshot(selection_file)
    )

    taxonomy_sha256 = {}

    for filename in TAXONOMY_FILES:
        if filename == "identity_technique_selection.csv":
            taxonomy_sha256[filename] = selection_sha256
            continue

        path = reference_dir / filename

        if not path.is_file():
            raise FileNotFoundError(
                f"Taxonomy reference file not found: {path}"
            )

        taxonomy_sha256[filename] = hashlib.sha256(
            path.read_bytes()
        ).hexdigest()

    prepared = prepare_refresh_data(
        bundle,
        selection=selection,
    )

    metadata = build_refresh_metadata(
        source_file,
        source_sha256,
        prepared,
        taxonomy_sha256,
    )

    return prepared, metadata