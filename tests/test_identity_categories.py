"""Tests for identity attack category analytics."""

from identity_threat_intelligence.analytics.identity_categories import (
    get_category_distribution,
    load_categories,
    load_technique_categories,
    validate_category_coverage,
)


def test_categories_exist():
    """The taxonomy must contain defined categories."""

    categories = load_categories()

    assert len(categories) > 0


def test_category_mappings_exist():
    """The classification must contain technique mappings."""

    mappings = load_technique_categories()

    assert len(mappings) > 0


def test_category_coverage():
    """Every database technique must be classified."""

    result = validate_category_coverage()

    assert result["valid"]
    assert result["missing_techniques"] == []
    assert result["unknown_techniques"] == []


def test_classified_technique_count():
    """The number of classified techniques must match the database."""

    result = validate_category_coverage()

    assert (
        result["classified_techniques"]
        == result["total_techniques"]
    )


def test_category_distribution():
    """All categories must appear in the distribution."""

    categories = load_categories()

    distribution = get_category_distribution()

    assert len(distribution) == len(categories)


def test_non_negative_counts():
    """Category counts must never be negative."""

    distribution = get_category_distribution()

    for category in distribution:

        assert category["technique_count"] >= 0
        assert category["actor_count"] >= 0


def test_distinct_category_ids():
    """Category identifiers must be unique."""

    distribution = get_category_distribution()

    ids = [
        category["category_id"]
        for category in distribution
    ]

    assert len(ids) == len(set(ids))


def test_distribution_order():
    """Categories must be ordered by descending actor count."""

    distribution = get_category_distribution()

    counts = [
        category["actor_count"]
        for category in distribution
    ]

    assert counts == sorted(counts, reverse=True)
