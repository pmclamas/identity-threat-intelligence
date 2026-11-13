
"""Tests for the intelligence report JSON Schema validator."""

from copy import deepcopy

import pytest
from jsonschema import ValidationError

from identity_threat_intelligence.intelligence.enrichment import (
    generate_enriched_report,
)
from identity_threat_intelligence.intelligence.report_validation import (
    load_report_schema,
    validate_report_schema,
)


@pytest.fixture(scope="module")
def valid_report():
    """Generate a valid report once for the schema tests."""
    return generate_enriched_report()


def test_report_schema_loads():
    """The versioned JSON Schema must load successfully."""

    schema = load_report_schema()

    assert schema["$schema"] == (
        "https://json-schema.org/draft/2020-12/schema"
    )

    assert schema["properties"]["schema_version"]["const"] == "1.0.0"


def test_valid_enriched_report_passes_schema(valid_report):
    """The current enriched report must satisfy its contract."""

    validate_report_schema(valid_report)

    assert valid_report["schema_version"] == "1.0.0"


def test_missing_required_report_field_rejected(valid_report):
    """Reject a report without a mandatory top-level field."""

    report = deepcopy(valid_report)
    del report["provenance"]

    with pytest.raises(ValidationError):
        validate_report_schema(report)


def test_invalid_schema_version_rejected(valid_report):
    """Reject a report claiming an unsupported schema version."""

    report = deepcopy(valid_report)
    report["schema_version"] = "2.0.0"

    with pytest.raises(ValidationError):
        validate_report_schema(report)


def test_invalid_evidence_record_rejected(valid_report):
    """Reject STIX evidence lacking a required identifier."""

    report = deepcopy(valid_report)

    finding = next(
        item
        for item in report["findings"]
        if item["traceability"]["evidence_records"]
    )

    del finding["traceability"]["evidence_records"][0][
        "relationship_stix_id"
    ]

    with pytest.raises(ValidationError):
        validate_report_schema(report)


def test_missing_category_metadata_rejected(valid_report):
    """Reject an identity category without required taxonomy metadata."""

    report = deepcopy(valid_report)

    category = next(
        item
        for item in report["findings"]
        if item["finding_type"] == "identity_category"
    )

    del category["traceability"]["category_id"]

    with pytest.raises(ValidationError):
        validate_report_schema(report)