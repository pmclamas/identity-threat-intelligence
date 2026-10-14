"""Load and validate the project's identity technique selection catalog."""

import csv
import re
from pathlib import Path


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


def load_technique_selection(
    file_path: Path = SELECTION_FILE,
) -> dict[str, dict[str, str]]:
    """Load the curated list of identity-related ATT&CK techniques."""

    if not file_path.is_file():
        raise FileNotFoundError(
            f"Technique selection catalog not found: {file_path}"
        )

    selection = {}

    with file_path.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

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
                    f"Invalid ATT&CK ID at row {row_number}: {attack_id}"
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
        raise ValueError("Technique selection catalog contains no entries.")

    return selection
