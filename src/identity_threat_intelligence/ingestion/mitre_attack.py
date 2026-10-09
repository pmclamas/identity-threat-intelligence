"""Load MITRE ATT&CK Enterprise data and extract identity-related techniques."""

import csv
import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]

INPUT_FILE = PROJECT_ROOT / "data" / "raw" / "enterprise-attack.json"
OUTPUT_FILE = PROJECT_ROOT / "data" / "processed" / "identity_techniques.csv"

IDENTITY_TECHNIQUE_IDS = {
    "T1078",      # Valid Accounts
    "T1110",      # Brute Force
    "T1110.003",  # Password Spraying
    "T1555",      # Credentials from Password Stores
    "T1550",      # Use Alternate Authentication Material
}


def load_attack_data(file_path: Path) -> dict:
    """Load the original MITRE ATT&CK STIX JSON bundle."""
    with file_path.open("r", encoding="utf-8") as file:
        return json.load(file)


def extract_techniques(bundle: dict) -> list[dict]:
    """Extract selected ATT&CK techniques and normalize their fields."""
    techniques = []

    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue

        if obj.get("revoked", False) or obj.get("x_mitre_deprecated", False):
            continue

        external_id = next(
            (
                ref["external_id"]
                for ref in obj.get("external_references", [])
                if ref.get("source_name") == "mitre-attack"
                and ref.get("external_id")
            ),
            None,
        )

        if external_id not in IDENTITY_TECHNIQUE_IDS:
            continue

        tactics = sorted(
            {
                phase["phase_name"]
                for phase in obj.get("kill_chain_phases", [])
                if phase.get("kill_chain_name") == "mitre-attack"
            }
        )

        techniques.append(
            {
                "attack_id": external_id,
                "name": obj.get("name", ""),
                "description": obj.get("description", ""),
                "tactics": "; ".join(tactics),
                "url": next(
                    (
                        ref["url"]
                        for ref in obj.get("external_references", [])
                        if ref.get("source_name") == "mitre-attack"
                        and ref.get("external_id") == external_id
                    ),
                    "",
                ),
                "is_subtechnique": obj.get("x_mitre_is_subtechnique", False),
            }
        )

    return sorted(techniques, key=lambda item: item["attack_id"])


def save_techniques(techniques: list[dict], output_file: Path) -> None:
    """Write normalized techniques to a CSV file."""
    output_file.parent.mkdir(parents=True, exist_ok=True)

    if not techniques:
        raise ValueError("No matching ATT&CK techniques were found.")

    with output_file.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=techniques[0].keys())
        writer.writeheader()
        writer.writerows(techniques)


def main() -> None:
    """Run the MITRE ATT&CK extraction pipeline."""
    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"ATT&CK dataset not found: {INPUT_FILE}\n"
            "Download the Enterprise ATT&CK STIX JSON dataset first."
        )

    bundle = load_attack_data(INPUT_FILE)
    techniques = extract_techniques(bundle)
    save_techniques(techniques, OUTPUT_FILE)

    print(f"ATT&CK objects loaded: {len(bundle.get('objects', []))}")
    print(f"Identity-related techniques extracted: {len(techniques)}")
    print(f"Output saved to: {OUTPUT_FILE}")

    for technique in techniques:
        print(f"{technique['attack_id']} - {technique['name']}")


if __name__ == "__main__":
    main()
