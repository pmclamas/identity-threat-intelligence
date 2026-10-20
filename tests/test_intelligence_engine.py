"""Tests for the unified intelligence findings engine."""

import json

import pytest

from identity_threat_intelligence.intelligence.models import (
    IntelligenceFinding,
)

from identity_threat_intelligence.intelligence.category_findings import (
    generate_category_findings,
)

from identity_threat_intelligence.intelligence.similarity_findings import (
    generate_similarity_findings,
)

from identity_threat_intelligence.intelligence.engine import (
    IntelligenceEngine,
)


def test_category_findings_count():
    """Generate one finding per identity attack category."""

    findings = generate_category_findings()

    assert len(findings) == 8


def test_category_finding_structure():
    """Category findings must contain category metrics."""

    findings = generate_category_findings()

    for finding in findings:

        assert isinstance(finding, IntelligenceFinding)

        assert finding.finding_type == "identity_category"

        assert finding.finding_id.startswith("CAT-")

        assert finding.metrics["technique_count"] >= 0

        assert finding.metrics["actor_count"] >= 0


def test_account_abuse_finding():
    """Validate the known Account Abuse category."""

    findings = generate_category_findings()

    account_abuse = next(
        finding
        for finding in findings
        if finding.finding_id == "CAT-ACCOUNT_ABUSE"
    )

    assert account_abuse.metrics["technique_count"] == 9

    assert account_abuse.metrics["actor_count"] == 67


def test_similarity_findings():
    """Generate structured behavioral similarity findings."""

    findings = generate_similarity_findings(
        limit=3,
        min_shared=2,
    )

    assert len(findings) == 3

    assert all(
        finding.finding_type == "actor_similarity"
        for finding in findings
    )


def test_similarity_finding_metrics():
    """Similarity metrics must remain within valid bounds."""

    findings = generate_similarity_findings(
        limit=5,
        min_shared=2,
    )

    for finding in findings:

        assert finding.metrics["shared_techniques_count"] >= 2

        assert (
            0
            <= finding.metrics["jaccard_similarity"]
            <= 1
        )


def test_similarity_identifier_normalization():
    """Similarity finding identifiers must use sorted actor IDs."""

    findings = generate_similarity_findings(
        limit=5,
        min_shared=2,
    )

    for finding in findings:

        expected_id = (
            f"SIM-{finding.actors[0]}-{finding.actors[1]}"
        )

        assert finding.finding_id == expected_id

        assert finding.actors == sorted(finding.actors)


def test_unified_engine():
    """The engine must combine all supported finding types."""

    engine = IntelligenceEngine()

    findings = engine.generate_findings()

    finding_types = {
        finding.finding_type
        for finding in findings
    }

    assert finding_types == {
        "technique_cooccurrence",
        "identity_category",
        "actor_similarity",
    }


def test_unique_finding_identifiers():
    """The unified engine must not generate duplicate identifiers."""

    engine = IntelligenceEngine()

    findings = engine.generate_findings()

    identifiers = [
        finding.finding_id
        for finding in findings
    ]

    assert len(identifiers) == len(set(identifiers))


def test_unified_report_structure():
    """The report must contain the expected sections."""

    engine = IntelligenceEngine()

    report = engine.generate_report()

    assert "total_findings" in report
    assert "finding_counts" in report
    assert "findings" in report
    assert "limitations" in report


def test_report_counts():
    """Finding counts must match the actual findings."""

    engine = IntelligenceEngine()

    report = engine.generate_report()

    assert report["total_findings"] == len(
        report["findings"]
    )

    assert report["total_findings"] == sum(
        report["finding_counts"].values()
    )


def test_report_json_serialization():
    """The unified report must be JSON serializable."""

    engine = IntelligenceEngine()

    report = engine.generate_report()

    serialized = json.dumps(report)

    assert isinstance(serialized, str)


def test_invalid_similarity_limit():
    """Invalid similarity limits must be rejected."""

    with pytest.raises(ValueError):
        generate_similarity_findings(limit=0)


def test_invalid_cooccurrence_limit():
    """Invalid co-occurrence limits must be rejected."""

    engine = IntelligenceEngine()

    with pytest.raises(ValueError):
        engine.generate_findings(
            cooccurrence_limit=0,
        )
