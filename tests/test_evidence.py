"""Tests for STIX relationship evidence extraction."""

import pytest

from identity_threat_intelligence.intelligence.evidence import (
    get_relationship_evidence,
    parse_external_references,
)


def test_parse_valid_external_references():
    """Valid JSON references must be parsed."""

    raw = (
        '[{"source_name": "Example Report", '
        '"url": "https://example.org/report"}]'
    )

    result = parse_external_references(raw)

    assert len(result) == 1

    assert result[0]["source_name"] == "Example Report"


def test_parse_empty_external_references():
    """Empty references must return an empty list."""

    assert parse_external_references(None) == []

    assert parse_external_references("") == []


def test_parse_invalid_json():
    """Invalid JSON must not crash evidence extraction."""

    result = parse_external_references(
        "invalid-json"
    )

    assert result == []


def test_parse_non_list_json():
    """External references must be represented as a list."""

    result = parse_external_references(
        '{"source_name": "Example"}'
    )

    assert result == []


def test_parse_filters_invalid_entries():
    """Non-dictionary reference entries must be ignored."""

    raw = (
        '[{"source_name": "Valid"}, '
        '"invalid-entry", 123]'
    )

    result = parse_external_references(raw)

    assert len(result) == 1


def test_invalid_actor_identifier():
    """Empty actor identifiers must be rejected."""

    with pytest.raises(ValueError):
        get_relationship_evidence(
            "",
            "T1555",
        )


def test_invalid_technique_identifier():
    """Empty technique identifiers must be rejected."""

    with pytest.raises(ValueError):
        get_relationship_evidence(
            "G0038",
            "",
        )


def test_unknown_actor_technique_pair():
    """Unknown associations must return no evidence."""

    result = get_relationship_evidence(
        "G999999",
        "T999999",
    )

    assert result == []


def test_known_relationship_structure():
    """Known associations must return structured evidence."""

    result = get_relationship_evidence(
        "G0038",
        "T1555",
    )

    assert isinstance(result, list)

    for record in result:

        assert "relationship_stix_id" in record

        assert "actor" in record

        assert "technique" in record

        assert "external_references" in record


def test_relationship_identifier_consistency():
    """Returned evidence must match requested ATT&CK IDs."""

    result = get_relationship_evidence(
        "G0038",
        "T1555",
    )

    for record in result:

        assert record["actor"]["attack_id"] == "G0038"

        assert record["technique"]["attack_id"] == "T1555"
