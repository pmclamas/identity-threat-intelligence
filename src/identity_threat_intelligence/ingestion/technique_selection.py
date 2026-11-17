"""Load and validate the project's identity technique selection catalog."""

import csv
import re
from pathlib import Path
import hashlib
import io


PROJECT_ROOT = Path(__file__).resolve().parents[3]

SELECTION_FILE = (
    PROJECT_ROOT
    / "data"
    / "reference"
    / "identity_technique_selection.csv"
)

REQUIRED_COLUMNS = {
    "attack_id",
    "category",
    "rationale",
}

ATTACK_ID_PATTERN = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def parse_technique_selection(
    source_bytes: bytes,
) -> dict[str, dict[str, str]]:
    """Parse and validate a technique selection from source bytes."""

    selection = {}

    text = source_bytes.decode("utf-8-sig")

    with io.StringIO(text, newline="") as file:
        reader = csv.DictReader(file)

        if reader.fieldnames is None:
            raise ValueError("Technique selection catalog is empty.")

        missing_columns = REQUIRED_COLUMNS - set(reader.fieldnames)

        if missing_columns:
            raise ValueError(
                f"Missing required columns: {sorted(missing_columns)}"
            )

        for row_number, row in enumerate(reader, start=2):
            if None in row:
                raise ValueError(
                    f"Unexpected extra columns at row {row_number}."
                )

            if any(value is None for value in row.values()):
                raise ValueError(
                    f"Incomplete CSV row at line {row_number}."
                )

            attack_id = row["attack_id"].strip()
            category = row["category"].strip()
            rationale = row["rationale"].strip()

            if not ATTACK_ID_PATTERN.fullmatch(attack_id):
                raise ValueError(
                    f"Invalid ATT&CK ID at row {row_number}: "
                    f"{attack_id}"
                )

            if not category or not rationale:
                raise ValueError(
                    f"Missing category or rationale at row {row_number}."
                )

            if attack_id in selection:
                raise ValueError(
                    f"Duplicate ATT&CK ID: {attack_id}"
                )

            selection[attack_id] = {
                "category": category,
                "rationale": rationale,
            }

    if not selection:
        raise ValueError(
            "Technique selection catalog contains no entries."
        )

    return selection


def load_technique_selection_snapshot(
    file_path: Path = SELECTION_FILE,
) -> tuple[dict[str, dict[str, str]], str]:
    """Load and hash the exact catalog bytes used for parsing."""

    if not file_path.is_file():
        raise FileNotFoundError(
            f"Technique selection catalog not found: {file_path}"
        )

    source_bytes = file_path.read_bytes()

    source_sha256 = hashlib.sha256(
        source_bytes
    ).hexdigest()

    selection = parse_technique_selection(source_bytes)

    return selection, source_sha256


def load_technique_selection(
    file_path: Path = SELECTION_FILE,
) -> dict[str, dict[str, str]]:
    """Load the curated identity ATT&CK technique selection."""

    selection, _ = load_technique_selection_snapshot(file_path)

    return selection