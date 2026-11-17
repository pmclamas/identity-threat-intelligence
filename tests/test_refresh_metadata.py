
"""Tests for ATT&CK refresh metadata preparation."""

from pathlib import Path

import pytest

from identity_threat_intelligence.ingestion import refresh_metadata
from identity_threat_intelligence.intelligence.report_provenance import (
    TAXONOMY_FILES,
)


@pytest.fixture
def valid_inputs():
    prepared = {
        "techniques": [{"attack_id": "T1078"}],
        "actors": [{"attack_id": "G0001"}],
        "relationships": [
            {"relationship_stix_id": "relationship--test"}
        ],
    }

    hashes = {
        filename: "b" * 64
        for filename in TAXONOMY_FILES
    }

    return prepared, hashes


def test_build_refresh_metadata(monkeypatch, valid_inputs):
    prepared, hashes = valid_inputs

    monkeypatch.setattr(
        refresh_metadata,
        "get_git_metadata",
        lambda: {
            "revision": "a" * 40,
            "working_tree_dirty": False,
        },
    )

    result = refresh_metadata.build_refresh_metadata(
        Path("enterprise-attack.json"),
        "c" * 64,
        prepared,
        hashes,
    )

    assert result["source_name"] == "enterprise-attack.json"
    assert result["source_sha256"] == "c" * 64
    assert result["taxonomy_sha256"] == hashes
    assert result["code_revision"] == "a" * 40
    assert result["code_working_tree_dirty"] is False
    assert result["technique_count"] == 1
    assert result["actor_count"] == 1
    assert result["relationship_count"] == 1


def test_invalid_source_hash_rejected(valid_inputs):
    prepared, hashes = valid_inputs

    with pytest.raises(ValueError, match="source SHA-256"):
        refresh_metadata.build_refresh_metadata(
            Path("enterprise-attack.json"),
            "invalid",
            prepared,
            hashes,
        )


def test_missing_taxonomy_hash_rejected(valid_inputs):
    prepared, hashes = valid_inputs
    del hashes[TAXONOMY_FILES[0]]

    with pytest.raises(ValueError, match="taxonomy checksum files"):
        refresh_metadata.build_refresh_metadata(
            Path("enterprise-attack.json"),
            "a" * 64,
            prepared,
            hashes,
        )


def test_incomplete_prepared_data_rejected(valid_inputs):
    prepared, hashes = valid_inputs
    del prepared["relationships"]

    with pytest.raises(ValueError, match="Incomplete prepared"):
        refresh_metadata.build_refresh_metadata(
            Path("enterprise-attack.json"),
            "a" * 64,
            prepared,
            hashes,
        )


def test_missing_git_metadata_is_supported(
    monkeypatch, valid_inputs
):
    prepared, hashes = valid_inputs

    monkeypatch.setattr(
        refresh_metadata,
        "get_git_metadata",
        lambda: {
            "revision": None,
            "working_tree_dirty": None,
        },
    )

    result = refresh_metadata.build_refresh_metadata(
        Path("enterprise-attack.json"),
        "a" * 64,
        prepared,
        hashes,
    )

    assert result["code_revision"] is None
    assert result["code_working_tree_dirty"] is None