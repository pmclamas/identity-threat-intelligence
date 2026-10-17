"""Tests for shared identity technique analytics."""

from identity_threat_intelligence.analytics.shared_techniques import (
    generate_shared_technique_report,
    get_actors_by_technique,
    get_shared_techniques_between_actors,
    get_single_actor_techniques,
    get_technique_distribution,
)

from identity_threat_intelligence.analytics.similarity import (
    get_actor_technique_sets,
)


def test_technique_distribution():
    """Distribution must contain the selected technique catalog."""

    distribution = get_technique_distribution()

    assert len(distribution) > 0

    for technique in distribution:
        assert technique["technique_id"]
        assert technique["actor_count"] >= 0


def test_distribution_order():
    """Technique distribution must be ordered by actor count."""

    distribution = get_technique_distribution()

    counts = [
        technique["actor_count"]
        for technique in distribution
    ]

    assert counts == sorted(counts, reverse=True)


def test_actors_by_technique():
    """Valid Accounts must have documented actor associations."""

    actors = get_actors_by_technique("T1078")

    assert len(actors) > 0

    actor_ids = [
        actor["actor_id"]
        for actor in actors
    ]

    assert len(actor_ids) == len(set(actor_ids))


def test_unknown_technique():
    """Unknown technique IDs must return an empty list."""

    actors = get_actors_by_technique("T9999")

    assert actors == []


def test_shared_techniques_consistency():
    """SQL shared techniques must match Python set intersection."""

    actor_sets = get_actor_technique_sets()

    actor_a = "G0016"
    actor_b = "G0007"

    expected = (
        actor_sets[actor_a]
        & actor_sets[actor_b]
    )

    results = get_shared_techniques_between_actors(
        actor_a,
        actor_b,
    )

    actual = {
        item["technique_id"]
        for item in results
    }

    assert actual == expected


def test_single_actor_techniques():
    """Single-actor techniques must have exactly one associated group."""

    results = get_single_actor_techniques()

    distribution = {
        item["technique_id"]: item["actor_count"]
        for item in get_technique_distribution()
    }

    for technique in results:
        assert distribution[technique["technique_id"]] == 1


def test_report_consistency():
    """Report categories must account for every selected technique."""

    report = generate_shared_technique_report()

    total = (
        report["techniques_with_multiple_actors"]
        + report["techniques_with_one_actor"]
        + report["techniques_without_actors"]
    )

    assert total == report["total_techniques"]


def test_report_structure():
    """Report must contain the required analytical sections."""

    report = generate_shared_technique_report()

    assert "technique_distribution" in report
    assert "single_actor_techniques" in report
    assert "limitations" in report
    assert report["source"] == "MITRE ATT&CK Enterprise"
