"""Tests for intelligence evidence integrity validation."""

from identity_threat_intelligence.intelligence.enrichment import (
    generate_enriched_report,
)
from identity_threat_intelligence.intelligence.evidence_validation import (
    is_valid_stix_relationship_id,
    validate_evidence_integrity,
)


def test_evidence_audit_structure():
    report = generate_enriched_report()
    audit = validate_evidence_integrity(report)

    assert "total_evidence_occurrences" in audit
    assert "unique_stix_relationships" in audit
    assert "mismatched_association_count" in audit


def test_evidence_occurrence_consistency():
    report = generate_enriched_report()
    audit = validate_evidence_integrity(report)

    assert (
        audit["total_evidence_occurrences"]
        == report["traceability_summary"]["evidence_records"]
    )


def test_unique_relationship_count():
    report = generate_enriched_report()
    audit = validate_evidence_integrity(report)

    assert (
        audit["unique_stix_relationships"]
        <= audit["total_evidence_occurrences"]
    )


def test_evidence_reuse_count():
    report = generate_enriched_report()
    audit = validate_evidence_integrity(report)

    assert audit["reused_evidence_occurrences"] == (
        audit["total_evidence_occurrences"]
        - audit["unique_stix_relationships"]
    )


def test_no_mismatched_associations():
    report = generate_enriched_report()
    audit = validate_evidence_integrity(report)

    assert audit["mismatched_association_count"] == 0


def test_no_missing_stix_identifiers():
    report = generate_enriched_report()
    audit = validate_evidence_integrity(report)

    assert audit["missing_stix_id_count"] == 0


def test_no_invalid_stix_identifiers():
    report = generate_enriched_report()
    audit = validate_evidence_integrity(report)

    assert audit["invalid_stix_id_count"] == 0

import copy

import pytest


VALID_RELATIONSHIP_ID = (
    "relationship--02e23a00-846a-4b86-9146-4a7354c23667"
)


@pytest.mark.parametrize(
    "relationship_id",
    [
        "",
        "relationship--garbage",
        "relationship--1234",
        "attack-pattern--02e23a00-846a-4b86-9146-4a7354c23667",
        "relationship--02e23a00-846a-4b86-9146-4a7354c2366z",
        None,
        12345,
    ],
)
def test_invalid_stix_relationship_identifiers(relationship_id):
    assert not is_valid_stix_relationship_id(relationship_id)


def test_valid_stix_relationship_identifier():
    assert is_valid_stix_relationship_id(VALID_RELATIONSHIP_ID)


def test_validator_detects_malformed_relationship_id():
    """A malformed relationship ID must fail the integrity audit."""

    report = generate_enriched_report()

    corrupted_report = copy.deepcopy(report)

    finding = next(
        item
        for item in corrupted_report["findings"]
        if item["traceability"]["mapping_status"] == "completed"
        and item["traceability"]["evidence_records"]
    )

    finding["traceability"]["evidence_records"][0][
        "relationship_stix_id"
    ] = "relationship--garbage"

    audit = validate_evidence_integrity(corrupted_report)

    assert audit["invalid_stix_id_count"] >= 1


def test_category_evidence_integrity():
    """Category evidence must pass association integrity checks."""

    report = generate_enriched_report()

    audit = validate_evidence_integrity(report)

    assert audit["mismatched_association_count"] == 0
    assert audit["missing_stix_id_count"] == 0
    assert audit["invalid_stix_id_count"] == 0
    assert audit["total_evidence_occurrences"] == 396


def test_category_evidence_corruption_detected():
    """A technique outside the category must be rejected."""

    import copy

    report = copy.deepcopy(generate_enriched_report())

    category = next(
        finding
        for finding in report["findings"]
        if finding["finding_id"] == "CAT-ACCOUNT_ABUSE"
    )

    category["traceability"]["evidence_records"][0][
        "technique"
    ]["attack_id"] = "T999999"

    audit = validate_evidence_integrity(report)

    assert audit["mismatched_association_count"] >= 1
