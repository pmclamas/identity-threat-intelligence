"""Independent analytics tests using synthetic ATT&CK associations."""

import pytest

from identity_threat_intelligence.analytics import (
    cooccurrence,
    similarity,
)


@pytest.fixture
def synthetic_technique_actors():
    """Return a controlled technique-to-actor dataset."""

    return {
        "T1078": {
            "TEST-G1",
            "TEST-G2",
            "TEST-G3",
        },
        "T1110.003": {
            "TEST-G1",
            "TEST-G2",
        },
        "T1555.003": {
            "TEST-G2",
            "TEST-G3",
        },
        "T1528": {
            "TEST-G4",
        },
    }


@pytest.fixture
def synthetic_actor_techniques():
    """Return the same dataset organized by actor."""

    return {
        "TEST-G1": {
            "T1078",
            "T1110.003",
        },
        "TEST-G2": {
            "T1078",
            "T1110.003",
            "T1555.003",
        },
        "TEST-G3": {
            "T1078",
            "T1555.003",
        },
        "TEST-G4": {
            "T1528",
        },
    }


@pytest.fixture
def mock_cooccurrence_data(
    monkeypatch,
    synthetic_technique_actors,
):
    """Replace database-backed technique associations with synthetic data."""

    monkeypatch.setattr(
        cooccurrence,
        "get_technique_actor_sets",
        lambda: synthetic_technique_actors,
    )


@pytest.fixture
def mock_similarity_data(
    monkeypatch,
    synthetic_actor_techniques,
):
    """Replace database-backed actor associations with synthetic data."""

    monkeypatch.setattr(
        similarity,
        "get_actor_technique_sets",
        lambda: synthetic_actor_techniques,
    )


def test_synthetic_cooccurrence_count(
    mock_cooccurrence_data,
):
    """Two groups must share Valid Accounts and Password Spraying."""

    result = cooccurrence.calculate_cooccurrence(
        "T1078",
        "T1110.003",
    )

    assert result["shared_actor_count"] == 2

    assert result["shared_actors"] == [
        "TEST-G1",
        "TEST-G2",
    ]


def test_synthetic_support(
    mock_cooccurrence_data,
):
    """Support must equal two shared groups divided by four groups."""

    result = cooccurrence.calculate_cooccurrence(
        "T1078",
        "T1110.003",
    )

    assert result["support"] == 0.5


def test_synthetic_jaccard(
    mock_cooccurrence_data,
):
    """Jaccard must equal two shared groups divided by three."""

    result = cooccurrence.calculate_cooccurrence(
        "T1078",
        "T1110.003",
    )

    assert result["jaccard_similarity"] == pytest.approx(
        0.6667
    )


def test_synthetic_disjoint_techniques(
    mock_cooccurrence_data,
):
    """Techniques without shared groups must have zero co-occurrence."""

    result = cooccurrence.calculate_cooccurrence(
        "T1078",
        "T1528",
    )

    assert result["shared_actor_count"] == 0
    assert result["support"] == 0.0
    assert result["jaccard_similarity"] == 0.0


def test_synthetic_ranking(
    mock_cooccurrence_data,
):
    """The top three pairs must have the expected shared counts."""

    results = cooccurrence.get_top_cooccurring_pairs(
        limit=3,
        min_shared=1,
        hierarchy_mode="different_families",
    )

    assert len(results) == 3

    assert [
        result["shared_actor_count"]
        for result in results
    ] == [2, 2, 1]


def test_synthetic_actor_similarity(
    mock_similarity_data,
):
    """Actor similarity must match the known set intersection."""

    result = similarity.compare_actors(
        "TEST-G1",
        "TEST-G2",
    )

    assert result["shared_techniques_count"] == 2
    assert result["union_techniques_count"] == 3

    assert result["similarity_score"] == pytest.approx(
        0.6667
    )


def test_synthetic_identical_actor_profiles(
    mock_similarity_data,
):
    """An actor compared with itself must have similarity one."""

    result = similarity.compare_actors(
        "TEST-G1",
        "TEST-G1",
    )

    assert result["similarity_score"] == 1.0


def test_synthetic_disjoint_actor_profiles(
    mock_similarity_data,
):
    """Actors without shared techniques must have zero similarity."""

    result = similarity.compare_actors(
        "TEST-G1",
        "TEST-G4",
    )

    assert result["shared_techniques_count"] == 0
    assert result["similarity_score"] == 0.0


def test_synthetic_hierarchy_filter(
    mock_cooccurrence_data,
):
    """Different-family mode must exclude same-family pairs."""

    results = cooccurrence.get_top_cooccurring_pairs(
        limit=100,
        min_shared=1,
        hierarchy_mode="different_families",
    )

    assert all(
        result["hierarchy"] == "different_families"
        for result in results
    )


def test_synthetic_minimum_shared_filter(
    mock_cooccurrence_data,
):
    """Minimum shared count must exclude weaker associations."""

    results = cooccurrence.get_top_cooccurring_pairs(
        limit=100,
        min_shared=2,
    )

    assert len(results) == 2

    assert all(
        result["shared_actor_count"] >= 2
        for result in results
    )
