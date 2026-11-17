
"""Tests for consistent STIX source snapshot loading."""

import hashlib
import json

import pytest

from identity_threat_intelligence.ingestion.refresh_source import (
    load_source_snapshot,
)


def test_source_snapshot_returns_bundle_and_correct_hash(tmp_path):
    """The checksum must correspond to the bytes actually parsed."""

    source_file = tmp_path / "enterprise-attack.json"

    bundle = {
        "type": "bundle",
        "id": "bundle--test",
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--test",
            }
        ],
    }

    source_bytes = json.dumps(bundle).encode("utf-8")

    source_file.write_bytes(source_bytes)

    loaded_bundle, source_hash = load_source_snapshot(
        source_file
    )

    assert loaded_bundle == bundle
    assert source_hash == hashlib.sha256(
        source_bytes
    ).hexdigest()


def test_source_snapshot_rejects_empty_bundle(tmp_path):
    """An empty STIX bundle must be rejected."""

    source_file = tmp_path / "empty.json"

    source_file.write_text(
        json.dumps({
            "type": "bundle",
            "objects": [],
        }),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="non-empty"):
        load_source_snapshot(source_file)


def test_source_snapshot_rejects_invalid_bundle_type(tmp_path):
    """A JSON object without STIX bundle type is invalid."""

    source_file = tmp_path / "invalid.json"

    source_file.write_text(
        json.dumps({
            "type": "attack-pattern",
            "objects": [{}],
        }),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="bundle type"):
        load_source_snapshot(source_file)


def test_source_snapshot_rejects_invalid_json(tmp_path):
    """Malformed JSON must not be accepted."""

    source_file = tmp_path / "malformed.json"
    source_file.write_text("{invalid", encoding="utf-8")

    with pytest.raises(json.JSONDecodeError):
        load_source_snapshot(source_file)


def test_source_snapshot_rejects_missing_file(tmp_path):
    """A missing dataset must raise FileNotFoundError."""

    source_file = tmp_path / "missing.json"

    with pytest.raises(FileNotFoundError):
        load_source_snapshot(source_file)