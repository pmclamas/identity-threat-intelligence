"""Tests for structured intelligence findings."""

import json

import pytest

from identity_threat_intelligence.intelligence.models import (
    IntelligenceFinding,
)

from identity_threat_intelligence.intelligence.findings import (
    generate_cooccurrence_findings,
)


def test_finding_creation():
    """IntelligenceFinding must support structured creation."""

    finding = IntelligenceFinding(
        finding_id="TEST-001",
        finding_type="test",
        title="Test Finding",
        summary="Synthetic test finding.",
        analytical_context="Used for validation.",
    )

    assert finding.finding_id == "TEST-001"
    assert finding.techniques == []
    assert finding.actors == []


def test_finding_serialization():
    """Findings must be convertible to dictionaries."""

    finding = IntelligenceFinding(
        finding_id="TEST-002",
        finding_type="test",
        title="Serialization Test",
        summary="Test summary.",
        analytical_context="Test context.",
    )

    result = finding.to_dict()

    assert isinstance(result, dict)
    assert result["finding_id"] == "TEST-002"


def test_finding_json_serializable():
    """Findings must support JSON serialization."""

    finding = IntelligenceFinding(
        finding_id="TEST-003",
        finding_type="test",
        title="JSON Test",
        summary="Test summary.",
        analytical_context="Test context.",
    )

    serialized = json.dumps(finding.to_dict())

    assert isinstance(serialized, str)


def test_findings_generation():
    """The engine must generate structured findings."""

    findings = generate_cooccurrence_findings(limit=3)

    assert len(findings) == 3

    assert all(
        isinstance(finding, IntelligenceFinding)
        for finding in findings
    )


def test_finding_identifiers():
    """Generated findings must have unique identifiers."""

    findings = generate_cooccurrence_findings(limit=10)

    identifiers = [
        finding.finding_id
        for finding in findings
    ]

    assert len(identifiers) == len(set(identifiers))


def test_finding_evidence():
    """Generated findings must include evidence references."""

    findings = generate_cooccurrence_findings(limit=3)

    for finding in findings:
        assert len(finding.evidence) > 0
        assert len(finding.actors) > 0


def test_finding_metrics():
    """Generated findings must include analytical metrics."""

    findings = generate_cooccurrence_findings(limit=3)

    for finding in findings:

        assert finding.metrics["shared_actor_count"] >= 2

        assert 0 <= finding.metrics["support"] <= 1

        assert (
            0
            <= finding.metrics["jaccard_similarity"]
            <= 1
        )


def test_finding_hierarchy():
    """Generated findings must use cross-family technique pairs."""

    findings = generate_cooccurrence_findings(limit=10)

    assert all(
        finding.metrics["hierarchy"] == "different_families"
        for finding in findings
    )


def test_finding_limit():
    """The requested limit must be respected."""

    findings = generate_cooccurrence_findings(limit=2)

    assert len(findings) <= 2


def test_invalid_finding_limit():
    """Invalid limits must be rejected."""

    with pytest.raises(ValueError):
        generate_cooccurrence_findings(limit=0)
