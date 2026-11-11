# Cria dez testes para verificar a estrutura, integridade, consistência e comportamento do Category Evidence Mapper.

"""Tests for identity category evidence mapping."""

import pytest

from identity_threat_intelligence.analytics.service import (
    AnalyticsService,
)
from identity_threat_intelligence.intelligence.category_evidence import (
    get_category_evidence,
)


def test_account_abuse_metrics():
    """Verify the established Account Abuse baseline."""
    result = get_category_evidence("ACCOUNT_ABUSE")

    assert result["technique_count"] == 9
    assert result["actor_count"] == 67
    assert result["expected_associations"] == 110
    assert result["covered_associations"] == 110
    assert result["missing_associations"] == 0
    assert result["coverage_ratio"] == 1.0


def test_all_category_counts_match_analytics():
    """Evidence mapping must preserve existing analytics metrics."""
    categories = AnalyticsService().get_category_distribution()

    assert len(categories) == 8

    for category in categories:
        mapped = get_category_evidence(category["category_id"])

        assert mapped["technique_count"] == category["technique_count"]
        assert mapped["actor_count"] == category["actor_count"]


def test_association_coverage_consistency():
    """Covered and missing associations must equal expected pairs."""
    categories = AnalyticsService().get_category_distribution()

    for category in categories:
        mapped = get_category_evidence(category["category_id"])

        assert (
            mapped["covered_associations"]
            + mapped["missing_associations"]
            == mapped["expected_associations"]
        )


def test_category_identifiers_are_unique():
    """Technique and actor IDs must not be duplicated."""
    mapped = get_category_evidence("ACCOUNT_ABUSE")

    assert len(mapped["technique_ids"]) == len(
        set(mapped["technique_ids"])
    )
    assert len(mapped["actor_ids"]) == len(
        set(mapped["actor_ids"])
    )


def test_evidence_matches_category_membership():
    """Every evidence record must reference a classified technique."""
    mapped = get_category_evidence("ACCOUNT_ABUSE")

    assert mapped["evidence_records"]

    for record in mapped["evidence_records"]:
        assert (
            record["technique"]["attack_id"]
            in mapped["technique_ids"]
        )
        assert (
            record["actor"]["attack_id"]
            in mapped["actor_ids"]
        )


def test_taxonomy_rationales_are_preserved():
    """Each classified technique must retain its rationale."""
    mapped = get_category_evidence("ACCOUNT_ABUSE")

    mappings = mapped["technique_mappings"]

    assert len(mappings) == mapped["technique_count"]

    for mapping in mappings:
        assert mapping["technique_id"] in mapped["technique_ids"]
        assert mapping["rationale"].strip()


def test_unknown_category_is_rejected():
    """Unknown categories must raise an explicit error."""
    with pytest.raises(ValueError, match="Unknown identity category"):
        get_category_evidence("UNKNOWN_CATEGORY")


def test_empty_category_identifier_is_rejected():
    """Empty and whitespace-only identifiers are invalid."""
    with pytest.raises(ValueError):
        get_category_evidence("")

    with pytest.raises(ValueError):
        get_category_evidence("   ")


def test_identity_discovery_has_no_selected_associations():
    """An empty category must not imply complete evidence coverage."""
    mapped = get_category_evidence("IDENTITY_DISCOVERY")

    assert mapped["technique_count"] == 0
    assert mapped["actor_count"] == 0
    assert mapped["expected_associations"] == 0
    assert mapped["covered_associations"] == 0
    assert mapped["evidence_records"] == []
    assert mapped["coverage_ratio"] is None


def test_category_mapping_is_deterministic():
    """Repeated mapping with unchanged inputs must be identical."""
    first = get_category_evidence("ACCOUNT_ABUSE")
    second = get_category_evidence("ACCOUNT_ABUSE")

    assert first == second
