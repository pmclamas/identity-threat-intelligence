
"""Negative and regression tests for STIX source provenance."""

from copy import deepcopy

import pytest

from identity_threat_intelligence.ingestion.mitre_attack import (
    INPUT_FILE,
    load_attack_data,
)
from identity_threat_intelligence.intelligence.enrichment import (
    generate_enriched_report,
)
from identity_threat_intelligence.intelligence.provenance_validation import (
    validate_source_provenance,
)


@pytest.fixture(scope="module")
def report():
    """Generate the current enriched intelligence report once."""
    return generate_enriched_report()


@pytest.fixture(scope="module")
def bundle():
    """Load the original ATT&CK STIX bundle once."""
    return load_attack_data(INPUT_FILE)


def first_evidence(report):
    """Return the first supported finding with evidence."""
    return next(
        finding
        for finding in report["findings"]
        if finding["traceability"]["mapping_status"] == "completed"
        and finding["traceability"]["evidence_records"]
    )


def assert_provenance_error(report, bundle, expected_error):
    """Assert that source validation detects a specific corruption."""

    result = validate_source_provenance(report, bundle)

    assert result["failed_evidence_occurrences"] >= 1
    assert result["verified_evidence_occurrences"] < (
        result["checked_evidence_occurrences"]
    )

    detected_errors = {
        error
        for issue in result["issues"]
        for error in issue["errors"]
    }

    assert expected_error in detected_errors


def test_valid_evidence_matches_original_source(report, bundle):
    """All attached evidence must match the original STIX bundle."""

    result = validate_source_provenance(report, bundle)

    assert result["checked_evidence_occurrences"] == 396
    assert result["verified_evidence_occurrences"] == 396
    assert result["failed_evidence_occurrences"] == 0
    assert result["verification_ratio"] == 1.0
    assert result["unique_verified_relationships"] == 224
    assert result["issues"] == []


def test_unknown_relationship_is_rejected(report, bundle):
    """A syntactically valid but nonexistent STIX ID must be rejected."""

    corrupted = deepcopy(report)
    finding = first_evidence(corrupted)

    finding["traceability"]["evidence_records"][0][
        "relationship_stix_id"
    ] = "relationship--00000000-0000-4000-8000-000000000001"

    assert_provenance_error(
        corrupted,
        bundle,
        "relationship_not_found",
    )


def test_actor_substitution_is_rejected(report, bundle):
    """A substituted actor STIX reference must be detected."""

    corrupted = deepcopy(report)
    finding = first_evidence(corrupted)

    finding["traceability"]["evidence_records"][0][
        "actor"
    ]["stix_id"] = "intrusion-set--00000000-0000-4000-8000-000000000001"

    assert_provenance_error(
        corrupted,
        bundle,
        "actor_source_ref_mismatch",
    )


def test_technique_substitution_is_rejected(report, bundle):
    """A substituted ATT&CK technique ID must be detected."""

    corrupted = deepcopy(report)
    finding = first_evidence(corrupted)

    finding["traceability"]["evidence_records"][0][
        "technique"
    ]["attack_id"] = "T999999"

    assert_provenance_error(
        corrupted,
        bundle,
        "technique_attack_id_mismatch",
    )


def test_modified_description_is_rejected(report, bundle):
    """An altered evidence description must be detected."""

    corrupted = deepcopy(report)
    finding = first_evidence(corrupted)

    finding["traceability"]["evidence_records"][0][
        "description"
    ] = "Modified evidence description."

    assert_provenance_error(
        corrupted,
        bundle,
        "description_mismatch",
    )


def test_modified_external_references_are_rejected(report, bundle):
    """Modified source references must be detected."""

    corrupted = deepcopy(report)
    finding = first_evidence(corrupted)

    record = finding["traceability"]["evidence_records"][0]
    record["external_references"] = []

    assert_provenance_error(
        corrupted,
        bundle,
        "external_references_mismatch",
    )


def test_revoked_relationship_is_rejected(report, bundle):
    """Revoked relationships must not pass source validation."""

    finding = first_evidence(report)

    relationship_id = finding["traceability"][
        "evidence_records"
    ][0]["relationship_stix_id"]

    # Create a modified bundle without changing the original fixture.
    modified_objects = []

    for obj in bundle["objects"]:
        if obj.get("id") == relationship_id:
            changed = dict(obj)
            changed["revoked"] = True
            modified_objects.append(changed)
        else:
            modified_objects.append(obj)

    modified_bundle = {
        **bundle,
        "objects": modified_objects,
    }

    assert_provenance_error(
        report,
        modified_bundle,
        "inactive_relationship",
    )

def test_empty_evidence_report(bundle):
    """An empty report must not imply successful verification."""

    empty_report = {
        "findings": [],
    }

    result = validate_source_provenance(empty_report, bundle)

    assert result["checked_evidence_occurrences"] == 0
    assert result["verified_evidence_occurrences"] == 0
    assert result["failed_evidence_occurrences"] == 0
    #Valor None é intencional. Sem evidências, não existe uma taxa de verificação calculável. Não confundir com 100% de sucesso.
    assert result["verification_ratio"] is None
    assert result["unique_verified_relationships"] == 0
    assert result["issues"] == []


def test_category_actor_substitution_detected(report, bundle):
    """Reject a different valid category actor for a STIX relationship."""

    corrupted = deepcopy(report)

    category = next(
        finding
        for finding in corrupted["findings"]
        if finding["finding_id"] == "CAT-ACCOUNT_ABUSE"
    )

    traceability = category["traceability"]
    record = traceability["evidence_records"][0]

    original_actor = record["actor"]["attack_id"]

    replacement_actor = next(
        actor_id
        for actor_id in traceability["actor_ids"]
        if actor_id != original_actor
    )

    # Both actors belong to the category, but only the original
    # actor is identified by this relationship's source_ref.
    record["actor"]["attack_id"] = replacement_actor

    assert_provenance_error(
        corrupted,
        bundle,
        "actor_attack_id_mismatch",
    )


def test_category_technique_substitution_detected(report, bundle):
    """Reject a different classified technique for a STIX relationship."""

    corrupted = deepcopy(report)

    category = next(
        finding
        for finding in corrupted["findings"]
        if finding["finding_id"] == "CAT-ACCOUNT_ABUSE"
    )

    traceability = category["traceability"]
    record = traceability["evidence_records"][0]

    original_technique = record["technique"]["attack_id"]

    replacement_technique = next(
        technique_id
        for technique_id in traceability["technique_ids"]
        if technique_id != original_technique
    )

    # The replacement is classified in the same category,
    # but it is not the target of this STIX relationship.
    record["technique"]["attack_id"] = replacement_technique

    assert_provenance_error(
        corrupted,
        bundle,
        "technique_attack_id_mismatch",
    )