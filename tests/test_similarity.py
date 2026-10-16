"""Tests for behavioral similarity analytics."""

import pytest

from identity_threat_intelligence.analytics.similarity import (
    compare_actors,
    get_actor_technique_sets,
    get_most_similar_actor_pairs,
    jaccard_similarity,
)


def test_jaccard_identical_sets():
    """Identical non-empty sets must have similarity 1."""

    assert jaccard_similarity(
        {"T1078", "T1110"},
        {"T1078", "T1110"},
    ) == 1.0


def test_jaccard_disjoint_sets():
    """Disjoint sets must have similarity 0."""

    assert jaccard_similarity(
        {"T1078"},
        {"T1110"},
    ) == 0.0


def test_jaccard_partial_overlap():
    """Partial overlap must produce the expected ratio."""

    result = jaccard_similarity(
        {"T1078", "T1110"},
        {"T1078", "T1555"},
    )

    assert result == pytest.approx(1 / 3)


def test_jaccard_empty_sets():
    """Two empty sets return zero by project convention."""

    assert jaccard_similarity(set(), set()) == 0.0


def test_actor_technique_sets():
    """Imported groups must have documented techniques."""

    actors = get_actor_technique_sets()

    assert len(actors) > 0

    for techniques in actors.values():
        assert len(techniques) > 0


def test_similarity_symmetry():
    """Similarity must be symmetric."""

    actors = list(get_actor_technique_sets())

    actor_a, actor_b = actors[:2]

    forward = compare_actors(actor_a, actor_b)
    reverse = compare_actors(actor_b, actor_a)

    assert (
        forward["similarity_score"]
        == reverse["similarity_score"]
    )


def test_unknown_actor():
    """Unknown actors must raise ValueError."""

    with pytest.raises(ValueError):
        compare_actors("G9999", "G0016")


def test_similarity_ranking():
    """Ranked similarity scores must be ordered descending."""

    results = get_most_similar_actor_pairs(
        limit=10,
        min_shared=2,
    )

    scores = [
        result["similarity_score"]
        for result in results
    ]

    assert scores == sorted(
        scores,
        reverse=True,
    )


def test_invalid_parameters():
    """Invalid ranking parameters must be rejected."""

    with pytest.raises(ValueError):
        get_most_similar_actor_pairs(limit=0)

    with pytest.raises(ValueError):
        get_most_similar_actor_pairs(min_shared=0)
