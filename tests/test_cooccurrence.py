"""Tests for identity technique co-occurrence analytics."""

import pytest

from identity_threat_intelligence.analytics.cooccurrence import (
    calculate_cooccurrence,
    generate_cooccurrence_report,
    get_technique_actor_sets,
    get_top_cooccurring_pairs,
)


def test_technique_actor_sets():
    """Technique associations must contain distinct actor IDs."""

    technique_actors = get_technique_actor_sets()

    assert len(technique_actors) > 0

    for actors in technique_actors.values():
        assert isinstance(actors, set)
        assert len(actors) > 0


def test_known_technique():
    """Valid Accounts must have documented actor associations."""

    technique_actors = get_technique_actor_sets()

    assert "T1078" in technique_actors
    assert len(technique_actors["T1078"]) > 0


def test_cooccurrence_symmetry():
    """Co-occurrence metrics must be symmetric."""

    forward = calculate_cooccurrence(
        "T1078",
        "T1110.003",
    )

    reverse = calculate_cooccurrence(
        "T1110.003",
        "T1078",
    )

    assert (
        forward["shared_actor_count"]
        == reverse["shared_actor_count"]
    )

    assert forward["support"] == reverse["support"]

    assert (
        forward["jaccard_similarity"]
        == reverse["jaccard_similarity"]
    )


def test_shared_actors_consistency():
    """Shared actor counts must match the returned actor list."""

    result = calculate_cooccurrence(
        "T1078",
        "T1110.003",
    )

    assert (
        result["shared_actor_count"]
        == len(result["shared_actors"])
    )


def test_metric_ranges():
    """Support and Jaccard must remain between zero and one."""

    result = calculate_cooccurrence(
        "T1078",
        "T1110.003",
    )

    assert 0 <= result["support"] <= 1

    assert 0 <= result["jaccard_similarity"] <= 1


def test_identical_techniques_rejected():
    """A technique cannot be compared with itself."""

    with pytest.raises(ValueError):
        calculate_cooccurrence("T1078", "T1078")


def test_unknown_technique():
    """Unknown techniques must raise ValueError."""

    with pytest.raises(ValueError):
        calculate_cooccurrence("T1078", "T9999")


def test_cooccurrence_ranking():
    """Results must be ordered by descending shared actor count."""

    results = get_top_cooccurring_pairs(
        limit=10,
        min_shared=2,
    )

    counts = [
        result["shared_actor_count"]
        for result in results
    ]

    assert counts == sorted(counts, reverse=True)


def test_invalid_ranking_parameters():
    """Invalid ranking parameters must be rejected."""

    with pytest.raises(ValueError):
        get_top_cooccurring_pairs(limit=0)

    with pytest.raises(ValueError):
        get_top_cooccurring_pairs(min_shared=0)


def test_report_structure():
    """The report must contain its analytical components."""

    report = generate_cooccurrence_report()

    assert "top_pairs" in report
    assert "methodology" in report
    assert "limitations" in report

    assert report["total_actors_analyzed"] > 0
