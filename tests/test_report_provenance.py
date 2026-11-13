
"""Tests for intelligence report provenance metadata."""

import json

import pytest

from identity_threat_intelligence.intelligence import (
    report_provenance as provenance,
)


def prepare_source(tmp_path, monkeypatch, manifest_hash=None):
    """Create an isolated dataset and optional source manifest."""

    dataset = tmp_path / "enterprise-attack.json"
    dataset.write_text('{"type": "bundle"}', encoding="utf-8")

    manifest = tmp_path / "source_manifest.json"

    monkeypatch.setattr(provenance, "INPUT_FILE", dataset)
    monkeypatch.setattr(provenance, "MANIFEST_FILE", manifest)

    if manifest_hash is not None:
        manifest.write_text(
            json.dumps(
                {
                    "sha256": manifest_hash,
                    "bundle_id": "bundle--test",
                }
            ),
            encoding="utf-8",
        )

    return dataset, manifest


def test_source_manifest_matched(tmp_path, monkeypatch):
    """Detect a manifest matching the dataset content."""

    dataset, manifest = prepare_source(
        tmp_path, monkeypatch
    )

    checksum = provenance.calculate_sha256(dataset)

    manifest.write_text(
        json.dumps({"sha256": checksum}),
        encoding="utf-8",
    )

    metadata = provenance.get_source_metadata()

    assert metadata["manifest_status"] == "matched"
    assert metadata["sha256"] == checksum
    assert metadata["manifest_sha256"] == checksum


def test_source_manifest_mismatched(tmp_path, monkeypatch):
    """Detect a manifest containing a different checksum."""

    prepare_source(
        tmp_path,
        monkeypatch,
        manifest_hash="0" * 64,
    )

    metadata = provenance.get_source_metadata()

    assert metadata["manifest_status"] == "mismatched"
    assert metadata["sha256"] != metadata["manifest_sha256"]


def test_missing_source_manifest(tmp_path, monkeypatch):
    """Report a missing manifest without creating it."""

    _, manifest = prepare_source(tmp_path, monkeypatch)

    metadata = provenance.get_source_metadata()

    assert metadata["manifest_status"] == "missing"
    assert metadata["manifest_sha256"] is None
    assert not manifest.exists()


def test_missing_taxonomy_file(tmp_path, monkeypatch):
    """Reject incomplete taxonomy reference datasets."""

    monkeypatch.setattr(
        provenance,
        "PROJECT_ROOT",
        tmp_path,
    )

    with pytest.raises(
        FileNotFoundError,
        match="Taxonomy reference file not found",
    ):
        provenance.get_taxonomy_metadata()


def test_git_unavailable(monkeypatch):
    """Return unknown Git metadata when Git is unavailable."""

    def unavailable(*args, **kwargs):
        raise FileNotFoundError("git not found")

    monkeypatch.setattr(
        provenance.subprocess,
        "run",
        unavailable,
    )

    metadata = provenance.get_git_metadata()

    assert metadata["revision"] is None
    assert metadata["working_tree_dirty"] is None


def test_report_provenance_metadata_structure(monkeypatch):
    """Preserve report parameters and explicit lineage limitations."""

    monkeypatch.setattr(
        provenance,
        "get_source_metadata",
        lambda: {
            "name": "enterprise-attack.json",
            "manifest_status": "matched",
        },
    )

    monkeypatch.setattr(
        provenance,
        "get_taxonomy_metadata",
        lambda: {
            filename: "a" * 64
            for filename in provenance.TAXONOMY_FILES
        },
    )

    monkeypatch.setattr(
        provenance,
        "get_git_metadata",
        lambda: {
            "revision": "test-revision",
            "working_tree_dirty": True,
        },
    )

    metadata = provenance.generate_report_provenance(
        cooccurrence_limit=5,
        similarity_limit=7,
        min_shared=3,
    )

    assert metadata["generated_at"]
    assert metadata["source_dataset"]["manifest_status"] == "matched"
    assert len(metadata["taxonomy_sha256"]) == 3

    assert metadata["database"]["source_lineage_verified"] is False
    assert metadata["database"]["lineage_status"] == "not_recorded"

    assert metadata["code"]["revision"] == "test-revision"
    assert metadata["code"]["working_tree_dirty"] is True

    assert metadata["generation_parameters"] == {
        "cooccurrence_limit": 5,
        "similarity_limit": 7,
        "min_shared": 3,
    }