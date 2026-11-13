
"""Tests for consolidated intelligence report validation."""

from copy import deepcopy

import pytest

from identity_threat_intelligence.ingestion.mitre_attack import (
    INPUT_FILE,
    load_attack_data,
)
from identity_threat_intelligence.intelligence.enrichment import (
    generate_enriched_report,
)
from identity_threat_intelligence.intelligence import (
    integrated_validation,
)


@pytest.fixture(scope="module")
def valid_report():
    return generate_enriched_report()


@pytest.fixture(scope="module")
def original_bundle():
    return load_attack_data(INPUT_FILE)


def test_valid_report_passes_all_checks(
    valid_report,
    original_bundle,
):
    result = integrated_validation.validate_integrated_report(
        valid_report,
        original_bundle,
    )

    assert result["is_valid"] is True
    assert result["total_checks"] == 4
    assert result["passed_checks"] == 4
    assert result["failed_checks"] == 0
    assert all(
        check["status"] == "passed"
        for check in result["checks"].values()
    )


def test_invalid_schema_fails_audit(
    valid_report,
    original_bundle,
):
    report = deepcopy(valid_report)
    del report["schema_version"]

    result = integrated_validation.validate_integrated_report(
        report,
        original_bundle,
    )

    assert result["is_valid"] is False
    assert result["checks"]["schema"]["status"] == "error"


def test_inconsistent_counts_fail_audit(
    valid_report,
    original_bundle,
):
    report = deepcopy(valid_report)
    report["total_findings"] += 1

    result = integrated_validation.validate_integrated_report(
        report,
        original_bundle,
    )

    assert result["is_valid"] is False
    assert result["checks"]["consistency"]["status"] == "failed"


def test_invalid_evidence_fails_audit(
    valid_report,
    original_bundle,
):
    report = deepcopy(valid_report)

    finding = next(
        item
        for item in report["findings"]
        if item["traceability"]["evidence_records"]
    )

    record = finding["traceability"]["evidence_records"][0]
    record["relationship_stix_id"] = "invalid-id"

    result = integrated_validation.validate_integrated_report(
        report,
        original_bundle,
    )

    assert result["is_valid"] is False
    assert (
        result["checks"]["evidence_integrity"]["status"]
        == "failed"
    )


def test_wrong_stix_bundle_fails_audit(valid_report):
    result = integrated_validation.validate_integrated_report(
        valid_report,
        {"type": "bundle", "objects": []},
    )

    assert result["is_valid"] is False
    assert (
        result["checks"]["source_provenance"]["status"]
        == "failed"
    )


def test_validator_exception_never_passes(
    valid_report,
    original_bundle,
    monkeypatch,
):
    def broken_validator(report):
        raise RuntimeError("Simulated validation failure")

    monkeypatch.setattr(
        integrated_validation,
        "validate_report_consistency",
        broken_validator,
    )

    result = integrated_validation.validate_integrated_report(
        valid_report,
        original_bundle,
    )

    assert result["is_valid"] is False
    assert result["checks"]["consistency"]["status"] == "error"
    assert result["checks"]["consistency"]["error_type"] == (
        "RuntimeError"
    )