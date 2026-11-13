
"""Tests for intelligence report consistency validation."""

from copy import deepcopy

import pytest

from identity_threat_intelligence.intelligence.enrichment import (
    generate_enriched_report,
)
from identity_threat_intelligence.intelligence.report_consistency import (
    validate_report_consistency,
)
from identity_threat_intelligence.intelligence.report_validation import (
    validate_report_schema,
)


@pytest.fixture(scope="module")
def valid_report():
    return generate_enriched_report()


def test_valid_report_is_consistent(valid_report):
    validate_report_schema(valid_report)

    result = validate_report_consistency(valid_report)

    assert result["is_consistent"] is True
    assert result["issue_count"] == 0
    assert result["issues"] == []
    assert result["checks_performed"] > 0


def test_incorrect_total_findings_detected(valid_report):
    report = deepcopy(valid_report)
    report["total_findings"] += 1

    result = validate_report_consistency(report)

    assert result["is_consistent"] is False
    assert any("total_findings" in issue for issue in result["issues"])


def test_duplicate_finding_id_detected(valid_report):
    report = deepcopy(valid_report)

    report["findings"][1]["finding_id"] = (
        report["findings"][0]["finding_id"]
    )

    result = validate_report_consistency(report)

    assert result["is_consistent"] is False
    assert any("Duplicate" in issue for issue in result["issues"])


def test_incorrect_association_count_detected(valid_report):
    report = deepcopy(valid_report)

    trace = report["findings"][0]["traceability"]
    trace["covered_associations"] += 1

    result = validate_report_consistency(report)

    assert result["is_consistent"] is False
    assert any(
        "association counts" in issue
        for issue in result["issues"]
    )


def test_incorrect_evidence_summary_detected(valid_report):
    report = deepcopy(valid_report)

    report["traceability_summary"]["evidence_records"] += 1

    result = validate_report_consistency(report)

    assert result["is_consistent"] is False
    assert any(
        "evidence_records" in issue
        for issue in result["issues"]
    )


def test_empty_category_coverage_detected(valid_report):
    report = deepcopy(valid_report)

    category = next(
        finding
        for finding in report["findings"]
        if finding["finding_id"] == "CAT-IDENTITY_DISCOVERY"
    )

    category["traceability"]["coverage_ratio"] = 1.0

    result = validate_report_consistency(report)

    assert result["is_consistent"] is False
    assert any(
        "coverage ratio" in issue
        for issue in result["issues"]
    )


def test_incorrect_category_mapping_detected(valid_report):
    report = deepcopy(valid_report)

    category = next(
        finding
        for finding in report["findings"]
        if finding["finding_id"] == "CAT-ACCOUNT_ABUSE"
    )

    category["traceability"]["technique_mappings"].pop()

    result = validate_report_consistency(report)

    assert result["is_consistent"] is False
    assert any(
        "technique mappings" in issue
        for issue in result["issues"]
    )