"""Tests for hierarchy-aware technique co-occurrence analytics."""

import pytest

from identity_threat_intelligence.analytics.cooccurrence import (
    get_top_cooccurring_pairs,
)


def test_default_mode():
    """Default mode must preserve previous behavior."""

    default_results = get_top_cooccurring_pairs(
        limit=10,
        min_shared=2,
    )

    explicit_results = get_top_cooccurring_pairs(
        limit=10,
        min_shared=2,
        hierarchy_mode="all",
    )

    assert default_results == explicit_results


def test_exclude_parent_child():
    """Parent-child pairs must be excluded when requested."""

    results = get_top_cooccurring_pairs(
        limit=1000,
        min_shared=1,
        hierarchy_mode="exclude_parent_child",
    )

    assert all(
        result["hierarchy"] != "parent_child"
        for result in results
    )


def test_different_families():
    """Only pairs from different families are allowed."""

    results = get_top_cooccurring_pairs(
        limit=1000,
        min_shared=1,
        hierarchy_mode="different_families",
    )

    assert all(
        result["hierarchy"] == "different_families"
        for result in results
    )


def test_hierarchy_metadata():
    """Every pair must include its hierarchy classification."""

    results = get_top_cooccurring_pairs(
        limit=20,
        min_shared=1,
    )

    valid_classifications = {
        "parent_child",
        "same_family",
        "different_families",
    }

    for result in results:
        assert result["hierarchy"] in valid_classifications


def test_invalid_hierarchy_mode():
    """Unknown hierarchy modes must be rejected."""

    with pytest.raises(ValueError):
        get_top_cooccurring_pairs(
            hierarchy_mode="invalid",
        )


def test_hierarchy_filter_subset():
    """Filtered pairs must belong to the unfiltered result set."""

    all_results = get_top_cooccurring_pairs(
        limit=1000,
        min_shared=1,
        hierarchy_mode="all",
    )

    filtered_results = get_top_cooccurring_pairs(
        limit=1000,
        min_shared=1,
        hierarchy_mode="different_families",
    )

    all_pairs = {
        (
            result["technique_a"],
            result["technique_b"],
        )
        for result in all_results
    }

    filtered_pairs = {
        (
            result["technique_a"],
            result["technique_b"],
        )
        for result in filtered_results
    }

    assert filtered_pairs <= all_pairs
