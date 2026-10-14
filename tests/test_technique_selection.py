"""Tests for the curated ATT&CK technique selection catalog."""

import pytest

from identity_threat_intelligence.ingestion.technique_selection import (
    load_technique_selection,
)


def test_selection_catalog_loads():
    """The curated selection catalog must load successfully."""

    selection = load_technique_selection()

    assert len(selection) == 29


def test_selection_contains_valid_accounts():
    """Valid Accounts must be included in the catalog."""

    selection = load_technique_selection()

    assert "T1078" in selection


def test_selection_contains_required_metadata():
    """Every selected technique must have a category and rationale."""

    selection = load_technique_selection()

    for attack_id, metadata in selection.items():

        assert attack_id.startswith("T")

        assert metadata["category"]

        assert metadata["rationale"]


def test_duplicate_attack_ids_are_rejected(tmp_path):
    """Duplicate ATT&CK IDs must cause validation failure."""

    catalog = tmp_path / "duplicate_selection.csv"

    catalog.write_text(
        "attack_id,category,rationale\n"
        "T1078,account_abuse,First entry\n"
        "T1078,account_abuse,Duplicate entry\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Duplicate ATT&CK ID"):
        load_technique_selection(catalog)


def test_invalid_attack_id_is_rejected(tmp_path):
    """Malformed ATT&CK IDs must be rejected."""

    catalog = tmp_path / "invalid_selection.csv"

    catalog.write_text(
        "attack_id,category,rationale\n"
        "INVALID,account_abuse,Invalid technique ID\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Invalid ATT&CK ID"):
        load_technique_selection(catalog)


def test_missing_catalog_is_rejected(tmp_path):
    """A missing catalog must raise FileNotFoundError."""

    missing_file = tmp_path / "missing.csv"

    with pytest.raises(FileNotFoundError):
        load_technique_selection(missing_file)
