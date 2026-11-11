"""Tests for intelligence evidence mapping."""

import pytest

from identity_threat_intelligence.intelligence.models import (
    IntelligenceFinding,
)

from identity_threat_intelligence.intelligence.evidence_mapping import (
    map_actor_technique_evidence,
    map_finding_evidence,
)


def test_known_association_mapping():
    """Known associations must have retrievable evidence."""

    result = map_actor_technique_evidence(
        actor_ids=["G0038"],
        technique_ids=["T1555"],
    )

    assert result["expected_associations"] == 1

    assert result["covered_associations"] == 1

    assert result["coverage_ratio"] == 1.0


def test_unknown_association_mapping():
    """Unknown associations must be reported as missing."""

    result = map_actor_technique_evidence(
        actor_ids=["G999999"],
        technique_ids=["T999999"],
    )

    assert result["expected_associations"] == 1

    assert result["covered_associations"] == 0

    assert result["missing_associations"] == 1

    assert result["coverage_ratio"] == 0.0


def test_empty_mapping():
    """Empty inputs must not generate associations."""

    result = map_actor_technique_evidence(
        actor_ids=[],
        technique_ids=[],
    )

    assert result["expected_associations"] == 0

    assert result["covered_associations"] == 0

    assert result["coverage_ratio"] == 0.0


def test_duplicate_associations():
    """Duplicate input identifiers must not duplicate pairs."""

    result = map_actor_technique_evidence(
        actor_ids=["G0038", "G0038"],
        technique_ids=["T1555", "T1555"],
    )

    assert result["expected_associations"] == 1


def test_mapping_structure():
    """Mapping results must contain the expected fields."""

    result = map_actor_technique_evidence(
        actor_ids=["G0038"],
        technique_ids=["T1555"],
    )

    expected_keys = {
        "expected_associations",
        "covered_associations",
        "missing_associations",
        "coverage_ratio",
        "evidence_records",
        "missing_pairs",
    }

    assert expected_keys <= set(result)


def test_coverage_consistency():
    """Covered and missing associations must sum to expected."""

    result = map_actor_technique_evidence(
        actor_ids=["G0038", "G999999"],
        technique_ids=["T1555"],
    )

    assert (
        result["covered_associations"]
        + result["missing_associations"]
        == result["expected_associations"]
    )


def test_supported_finding_mapping():
    """Supported finding types must be mapped."""

    finding = IntelligenceFinding(
        finding_id="TEST-COOC",
        finding_type="technique_cooccurrence",
        title="Test",
        summary="Test",
        analytical_context="Test",
        actors=["G0038"],
        techniques=["T1555"],
    )

    result = map_finding_evidence(finding)

    assert result["mapping_status"] == "completed"

    assert result["expected_associations"] == 1


def test_unsupported_finding_mapping():
    """Unsupported finding types must be explicitly identified."""

    finding = IntelligenceFinding(
        finding_id="TEST-CAT",
        finding_type="unknown_finding_type",
        title="Test",
        summary="Test",
        analytical_context="Test",
    )

    result = map_finding_evidence(finding)

    assert result["mapping_status"] == "not_supported"


def test_evidence_records_preserved():
    """Mapping must preserve retrieved evidence records."""

    result = map_actor_technique_evidence(
        actor_ids=["G0038"],
        technique_ids=["T1555"],
    )

    assert len(result["evidence_records"]) >= 1

    assert result["evidence_records"][0][
        "relationship_stix_id"
    ]


def test_missing_pair_identifiers():
    """Missing associations must preserve requested identifiers."""

    result = map_actor_technique_evidence(
        actor_ids=["G999999"],
        technique_ids=["T999999"],
    )

    assert result["missing_pairs"] == [
        {
            "actor_id": "G999999",
            "technique_id": "T999999",
        }
    ]


def test_identity_category_finding_mapping():
    """An identity category finding must retrieve documented evidence."""

    finding = IntelligenceFinding(
        finding_id="CAT-ACCOUNT_ABUSE",
        finding_type="identity_category",
        title="Account Abuse",
        summary="Test",
        analytical_context="Test",
        metrics={"category_id": "ACCOUNT_ABUSE"},
    )

    result = map_finding_evidence(finding)

    assert result["mapping_status"] == "completed"
    assert result["technique_count"] == 9
    assert result["actor_count"] == 67
    assert result["expected_associations"] == 110
    assert result["covered_associations"] == 110
    assert result["missing_associations"] == 0
    assert result["coverage_ratio"] == 1.0
    assert len(result["evidence_records"]) == 110


def test_empty_identity_category_finding_mapping():
    """An empty category must remain mapped without artificial coverage."""

    finding = IntelligenceFinding(
        finding_id="CAT-IDENTITY_DISCOVERY",
        finding_type="identity_category",
        title="Identity Discovery",
        summary="Test",
        analytical_context="Test",
        metrics={"category_id": "IDENTITY_DISCOVERY"},
    )

    result = map_finding_evidence(finding)

    assert result["mapping_status"] == "completed"
    assert result["technique_count"] == 0
    assert result["actor_count"] == 0
    assert result["expected_associations"] == 0
    assert result["evidence_records"] == []
    assert result["coverage_ratio"] is None
