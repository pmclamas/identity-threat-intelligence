"""Tests for intelligence finding evidence enrichment."""

from identity_threat_intelligence.intelligence.enrichment import (
    enrich_finding,
    generate_enriched_report,
)
from identity_threat_intelligence.intelligence.models import (
    IntelligenceFinding,
)


def make_finding(
    finding_type: str,
    actors: list[str] | None = None,
    techniques: list[str] | None = None,
) -> IntelligenceFinding:
    """Build a minimal finding for testing."""

    return IntelligenceFinding(
        finding_id="TEST-001",
        finding_type=finding_type,
        title="Test finding",
        summary="Test summary",
        analytical_context="Test context",
        actors=actors or [],
        techniques=techniques or [],
    )


def test_enrichment_preserves_original_fields():
    finding = make_finding(
        "technique_cooccurrence",
        actors=["G0038"],
        techniques=["T1555"],
    )

    enriched = enrich_finding(finding)

    assert enriched["finding_id"] == finding.finding_id
    assert enriched["finding_type"] == finding.finding_type
    assert enriched["actors"] == finding.actors
    assert enriched["techniques"] == finding.techniques


def test_enrichment_attaches_traceability():
    finding = make_finding(
        "technique_cooccurrence",
        actors=["G0038"],
        techniques=["T1555"],
    )

    enriched = enrich_finding(finding)

    assert "traceability" in enriched
    assert enriched["traceability"]["mapping_status"] == "completed"
    assert enriched["traceability"]["covered_associations"] == 1


def test_enrichment_preserves_stix_relationship():
    finding = make_finding(
        "actor_similarity",
        actors=["G0038"],
        techniques=["T1555"],
    )

    enriched = enrich_finding(finding)

    records = enriched["traceability"]["evidence_records"]

    assert records
    assert records[0]["relationship_stix_id"]


def test_category_mapping_is_supported():
    """Category findings must use the category evidence mapper."""

    finding = make_finding("identity_category")

    finding.metrics["category_id"] = "ACCOUNT_ABUSE"

    enriched = enrich_finding(finding)

    assert enriched["traceability"]["mapping_status"] == "completed"
    assert enriched["traceability"]["technique_count"] == 9
    assert enriched["traceability"]["actor_count"] == 67
    assert enriched["traceability"]["expected_associations"] == 110


def test_original_finding_is_not_modified():
    finding = make_finding(
        "technique_cooccurrence",
        actors=["G0038"],
        techniques=["T1555"],
    )

    original = finding.to_dict()

    enrich_finding(finding)

    assert finding.to_dict() == original


def test_enriched_report_consistency():
    report = generate_enriched_report()

    summary = report["traceability_summary"]

    assert report["total_findings"] == len(report["findings"])
    assert summary["total_findings"] == report["total_findings"]

    assert (
        summary["mapped_findings"]
        + summary["unsupported_findings"]
        == summary["total_findings"]
    )

    assert (
        summary["covered_associations"]
        + summary["missing_associations"]
        == summary["expected_associations"]
    )


def test_enriched_report_maps_all_findings():
    report = generate_enriched_report()

    summary = report["traceability_summary"]

    assert summary["total_findings"] == 28
    assert summary["mapped_findings"] == 28
    assert summary["unsupported_findings"] == 0


def test_enriched_report_preserves_empty_categories():
    report = generate_enriched_report()

    summary = report["traceability_summary"]

    assert summary["mapped_findings_without_associations"] == 1

    category = next(
        finding
        for finding in report["findings"]
        if finding["finding_id"] == "CAT-IDENTITY_DISCOVERY"
    )

    assert category["traceability"]["mapping_status"] == "completed"
    assert category["traceability"]["expected_associations"] == 0
    assert category["traceability"]["coverage_ratio"] is None
