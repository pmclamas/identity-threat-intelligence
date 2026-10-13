"""Validation utilities for normalized ATT&CK techniques."""

REQUIRED_FIELDS = {
    "attack_id",
    "name",
    "description",
    "tactics",
    "url",
    "is_subtechnique",
}


def validate_techniques(techniques: list[dict]) -> None:
    """Validate normalized technique records."""

    if not techniques:
        raise ValueError("The technique dataset is empty.")

    seen_ids = set()

    for index, technique in enumerate(techniques, start=1):
        missing_fields = REQUIRED_FIELDS - technique.keys()

        if missing_fields:
            raise ValueError(
                f"Record {index} is missing fields: "
                f"{sorted(missing_fields)}"
            )

        attack_id = technique["attack_id"]
        name = technique["name"]

        if not attack_id or not name:
            raise ValueError(
                f"Record {index} has an empty ATT&CK ID or name."
            )

        if attack_id in seen_ids:
            raise ValueError(
                f"Duplicate ATT&CK ID found: {attack_id}"
            )

        seen_ids.add(attack_id)

        if not attack_id.startswith("T"):
            raise ValueError(
                f"Invalid ATT&CK ID format: {attack_id}"
            )

        if technique["is_subtechnique"] not in (True, False):
            raise ValueError(
                f"Invalid sub-technique flag for {attack_id}"
            )
