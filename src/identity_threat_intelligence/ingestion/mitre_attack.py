"""Load MITRE ATT&CK Enterprise data and extract identity-related techniques."""

import csv
import json
import logging
from pathlib import Path

from identity_threat_intelligence.ingestion.technique_selection import (
    load_technique_selection,
)


PROJECT_ROOT = Path(__file__).resolve().parents[3]

INPUT_FILE = PROJECT_ROOT / "data" / "raw" / "enterprise-attack.json"

OUTPUT_FILE = (
    PROJECT_ROOT / "data" / "processed" / "identity_techniques.csv"
)

logger = logging.getLogger(__name__)


def load_attack_data(file_path: Path) -> dict:
    """Load the original MITRE ATT&CK STIX JSON bundle."""

    with file_path.open("r", encoding="utf-8") as file:
        return json.load(file)


def get_attack_id(obj: dict) -> str | None:
    """Extract the MITRE ATT&CK external ID from a STIX object."""

    for reference in obj.get("external_references", []):

        if reference.get("source_name") == "mitre-attack":
            return reference.get("external_id")

    return None


def get_attack_url(obj: dict) -> str:
    """Extract the official MITRE ATT&CK URL."""

    for reference in obj.get("external_references", []):

        if reference.get("source_name") == "mitre-attack":
            return reference.get("url", "")

    return ""


def extract_techniques(
    bundle: dict,
    selection: dict[str, dict[str, str]] | None = None,
) -> list[dict]:
    """Extract selected, active identity-related ATT&CK techniques."""

    if selection is None:
        selection = load_technique_selection()

    techniques = []

    found_ids = set()
    inactive_ids = set()

    for obj in bundle.get("objects", []):

        if obj.get("type") != "attack-pattern":
            continue

        attack_id = get_attack_id(obj)

        if attack_id not in selection:
            continue

        if obj.get("revoked", False) or obj.get("x_mitre_deprecated", False):
            inactive_ids.add(attack_id)
            continue

        found_ids.add(attack_id)

        tactics = [
            phase.get("phase_name", "")
            for phase in obj.get("kill_chain_phases", [])
            if phase.get("kill_chain_name") == "mitre-attack"
        ]

        techniques.append(
            {
                "attack_id": attack_id,
                "name": obj.get("name", ""),
                "description": obj.get("description", ""),
                "tactics": ", ".join(sorted(set(tactics))),
                "url": get_attack_url(obj),
                "is_subtechnique": obj.get(
                    "x_mitre_is_subtechnique", False
                ),
            }
        )

    selected_ids = set(selection)

    missing_ids = selected_ids - found_ids

    if missing_ids:

        for attack_id in sorted(missing_ids):

            if attack_id in inactive_ids:
                reason = "revoked or deprecated"
            else:
                reason = "not found in active ATT&CK dataset"

            logger.error(
                "Selected technique %s: %s",
                attack_id,
                reason,
            )

        raise ValueError(
            f"{len(missing_ids)} selected ATT&CK techniques "
            "could not be validated."
        )

    techniques.sort(key=lambda item: item["attack_id"])

    return techniques


def save_techniques(
    techniques: list[dict],
    output_file: Path,
) -> None:
    """Save normalized ATT&CK techniques to CSV."""

    output_file.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "attack_id",
        "name",
        "description",
        "tactics",
        "url",
        "is_subtechnique",
    ]

    with output_file.open(
        "w",
        encoding="utf-8",
        newline="",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
        )

        writer.writeheader()
        writer.writerows(techniques)


def main() -> None:
    """Run the MITRE ATT&CK extraction independently."""

    bundle = load_attack_data(INPUT_FILE)

    techniques = extract_techniques(bundle)

    save_techniques(techniques, OUTPUT_FILE)

    print(
        f"Extracted {len(techniques)} identity-related "
        "MITRE ATT&CK techniques."
    )

    print(f"Output: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
