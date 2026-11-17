
"""Tests for integrated ATT&CK refresh input preparation."""

import hashlib
import json

import pytest

from identity_threat_intelligence.ingestion import (
    refresh_inputs,
    refresh_metadata,
)


@pytest.fixture
def input_files(tmp_path):
    source_file = tmp_path / "enterprise-attack.json"
    reference_dir = tmp_path / "reference"
    reference_dir.mkdir()

    bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--test",
            }
        ],
    }

    source_bytes = json.dumps(bundle).encode("utf-8")
    source_file.write_bytes(source_bytes)

    selection_file = (
        reference_dir / "identity_technique_selection.csv"
    )

    selection_bytes = (
        b"attack_id,category,rationale\n"
        b"T1078,ACCOUNT_ABUSE,Valid accounts\n"
    )
    selection_file.write_bytes(selection_bytes)

    for filename in (
        "identity_attack_categories.csv",
        "identity_technique_categories.csv",
    ):
        (reference_dir / filename).write_text(
            "example,value\n",
            encoding="utf-8",
        )

    return source_file, selection_file, reference_dir


def test_refresh_inputs_use_consistent_snapshots(
    input_files, monkeypatch
):
    source_file, selection_file, reference_dir = input_files

    received = {}

    def fake_prepare(bundle, selection=None):
        received["bundle"] = bundle
        received["selection"] = selection

        return {
            "techniques": [{"attack_id": "T1078"}],
            "actors": [{"attack_id": "G0001"}],
            "relationships": [
                {"relationship_stix_id": "relationship--test"}
            ],
        }

    monkeypatch.setattr(
        refresh_inputs,
        "prepare_refresh_data",
        fake_prepare,
    )

    monkeypatch.setattr(
        refresh_metadata,
        "get_git_metadata",
        lambda: {
            "revision": None,
            "working_tree_dirty": None,
        },
    )

    prepared, metadata = refresh_inputs.prepare_refresh_inputs(
        source_file,
        selection_file,
        reference_dir,
    )

    assert received["bundle"]["type"] == "bundle"
    assert "T1078" in received["selection"]

    assert metadata["source_sha256"] == hashlib.sha256(
        source_file.read_bytes()
    ).hexdigest()

    assert metadata["taxonomy_sha256"][
        "identity_technique_selection.csv"
    ] == hashlib.sha256(
        selection_file.read_bytes()
    ).hexdigest()

    assert metadata["technique_count"] == 1
    assert metadata["actor_count"] == 1
    assert metadata["relationship_count"] == 1

    assert len(prepared["techniques"]) == 1


def test_missing_reference_file_blocks_preparation(
    input_files, monkeypatch
):
    source_file, selection_file, reference_dir = input_files

    (reference_dir / "identity_attack_categories.csv").unlink()

    def unexpected_prepare(*args, **kwargs):
        raise AssertionError("Preparation should not start.")

    monkeypatch.setattr(
        refresh_inputs,
        "prepare_refresh_data",
        unexpected_prepare,
    )

    with pytest.raises(
        FileNotFoundError,
        match="Taxonomy reference file not found",
    ):
        refresh_inputs.prepare_refresh_inputs(
            source_file,
            selection_file,
            reference_dir,
        )


def test_invalid_selection_blocks_preparation(
    input_files, monkeypatch
):
    source_file, selection_file, reference_dir = input_files

    selection_file.write_text(
        "attack_id,category,rationale\n"
        "INVALID,ACCOUNT_ABUSE,Invalid identifier\n",
        encoding="utf-8",
    )

    def unexpected_prepare(*args, **kwargs):
        raise AssertionError("Preparation should not start.")

    monkeypatch.setattr(
        refresh_inputs,
        "prepare_refresh_data",
        unexpected_prepare,
    )

    with pytest.raises(ValueError, match="Invalid ATT&CK ID"):
        refresh_inputs.prepare_refresh_inputs(
            source_file,
            selection_file,
            reference_dir,
        )