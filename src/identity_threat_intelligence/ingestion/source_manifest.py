"""Generate provenance metadata for the MITRE ATT&CK source dataset."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from identity_threat_intelligence.ingestion.mitre_attack import (
    INPUT_FILE,
    PROJECT_ROOT,
)


MANIFEST_FILE = (
    PROJECT_ROOT
    / "data"
    / "reference"
    / "source_manifest.json"
)


def calculate_sha256(file_path: Path) -> str:
    """Calculate the SHA-256 checksum of a file."""

    digest = hashlib.sha256()

    with file_path.open("rb") as file:

        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def generate_manifest() -> dict:
    """Generate a provenance manifest for the source dataset."""

    if not INPUT_FILE.is_file():
        raise FileNotFoundError(
            f"MITRE ATT&CK dataset not found: {INPUT_FILE}"
        )

    with INPUT_FILE.open("r", encoding="utf-8") as file:
        bundle = json.load(file)

    manifest = {
        "source": "MITRE ATT&CK Enterprise",
        "source_repository": (
            "https://github.com/mitre-attack/attack-stix-data"
        ),
        "dataset": "enterprise-attack.json",
        "format": "STIX 2.1 JSON",
        "bundle_id": bundle.get("id"),
        "stix_spec_version": bundle.get("spec_version"),
        "sha256": calculate_sha256(INPUT_FILE),
        "manifest_generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
    }

    MANIFEST_FILE.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with MANIFEST_FILE.open(
        "w",
        encoding="utf-8",
    ) as file:

        json.dump(
            manifest,
            file,
            indent=2,
        )

    return manifest


def main() -> None:
    """Generate and display the source manifest."""

    manifest = generate_manifest()

    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
