
"""Tests for identity technique selection snapshots."""

import hashlib

import pytest

from identity_threat_intelligence.ingestion.technique_selection import (
    load_technique_selection,
    load_technique_selection_snapshot,
    parse_technique_selection,
)


def test_snapshot_hash_matches_parsed_bytes(tmp_path):
    source_file = tmp_path / "selection.csv"

    source_bytes = (
        b"attack_id,category,rationale\n"
        b"T1078,ACCOUNT_ABUSE,Valid account abuse\n"
    )

    source_file.write_bytes(source_bytes)

    selection, source_hash = (
        load_technique_selection_snapshot(source_file)
    )

    assert source_hash == hashlib.sha256(
        source_bytes
    ).hexdigest()

    assert selection["T1078"] == {
        "category": "ACCOUNT_ABUSE",
        "rationale": "Valid account abuse",
    }


def test_existing_loader_remains_compatible(tmp_path):
    source_file = tmp_path / "selection.csv"

    source_file.write_text(
        "attack_id,category,rationale\n"
        "T1078,ACCOUNT_ABUSE,Valid account abuse\n",
        encoding="utf-8",
    )

    original = load_technique_selection(source_file)

    snapshot, _ = load_technique_selection_snapshot(
        source_file
    )

    assert original == snapshot


def test_snapshot_supports_utf8_bom(tmp_path):
    source_file = tmp_path / "selection.csv"

    source_file.write_bytes(
        b"\xef\xbb\xbf"
        b"attack_id,category,rationale\n"
        b"T1078,ACCOUNT_ABUSE,Valid account abuse\n"
    )

    selection, source_hash = (
        load_technique_selection_snapshot(source_file)
    )

    assert "T1078" in selection

    assert source_hash == hashlib.sha256(
        source_file.read_bytes()
    ).hexdigest()


def test_invalid_snapshot_is_rejected():
    source_bytes = (
        b"attack_id,category,rationale\n"
        b"T1078,ACCOUNT_ABUSE,First entry\n"
        b"T1078,ACCOUNT_ABUSE,Duplicate entry\n"
    )

    with pytest.raises(
        ValueError,
        match="Duplicate ATT&CK ID",
    ):
        parse_technique_selection(source_bytes)