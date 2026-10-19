"""MITRE ATT&CK technique hierarchy utilities.

Provide helpers for distinguishing parent techniques,
subtechniques, and technique families.
"""

import re


ATTACK_ID_PATTERN = re.compile(
    r"^(T\d{4})(?:\.(\d{3}))?$"
)


def parse_technique_id(technique_id: str) -> dict:
    """Parse a MITRE ATT&CK technique or subtechnique ID."""

    match = ATTACK_ID_PATTERN.fullmatch(technique_id)

    if not match:
        raise ValueError(
            f"Invalid ATT&CK technique ID: {technique_id}"
        )

    parent_id = match.group(1)
    subtechnique_number = match.group(2)

    return {
        "technique_id": technique_id,
        "parent_id": parent_id,
        "is_subtechnique": subtechnique_number is not None,
        "subtechnique_number": subtechnique_number,
    }


def get_parent_technique_id(technique_id: str) -> str:
    """Return the parent technique identifier."""

    return parse_technique_id(technique_id)["parent_id"]


def is_subtechnique(technique_id: str) -> bool:
    """Check whether an ATT&CK ID identifies a subtechnique."""

    return parse_technique_id(
        technique_id
    )["is_subtechnique"]


def are_same_family(
    technique_a: str,
    technique_b: str,
) -> bool:
    """Check whether two techniques belong to the same family."""

    return (
        get_parent_technique_id(technique_a)
        == get_parent_technique_id(technique_b)
    )


def is_parent_child_pair(
    technique_a: str,
    technique_b: str,
) -> bool:
    """Check whether two IDs form a parent-subtechnique pair."""

    if technique_a == technique_b:
        return False

    if not are_same_family(technique_a, technique_b):
        return False

    return (
        is_subtechnique(technique_a)
        != is_subtechnique(technique_b)
    )


def classify_technique_pair(
    technique_a: str,
    technique_b: str,
) -> str:
    """Classify the hierarchical relationship between two IDs."""

    if technique_a == technique_b:
        return "identical"

    if is_parent_child_pair(
        technique_a,
        technique_b,
    ):
        return "parent_child"

    if are_same_family(
        technique_a,
        technique_b,
    ):
        return "same_family"

    return "different_families"
