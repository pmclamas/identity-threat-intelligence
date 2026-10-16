"""Tests for the Identity Threat Intelligence Analytics Engine."""

from identity_threat_intelligence.analytics.engine import (
    generate_analytics_report,
    get_actor_profile,
    get_top_actors,
    get_top_techniques,
)

from identity_threat_intelligence.analytics.metrics import (
    get_overview_metrics,
)


def test_overview_metrics():
    """Overview metrics must contain valid dataset counts."""

    metrics = get_overview_metrics()

    assert metrics["total_techniques"] > 0
    assert metrics["total_threat_actors"] > 0
    assert metrics["total_relationships"] > 0

    assert (
        metrics["distinct_actor_technique_pairs"]
        <= metrics["total_relationships"]
    )


def test_technique_coverage_range():
    """Technique coverage must remain between 0 and 100 percent."""

    metrics = get_overview_metrics()

    assert 0 <= metrics["technique_coverage_percent"] <= 100


def test_top_techniques():
    """Technique rankings must contain valid results."""

    techniques = get_top_techniques(limit=10)

    assert 0 < len(techniques) <= 10

    for technique in techniques:
        assert technique["attack_id"]
        assert technique["name"]
        assert technique["actor_count"] > 0


def test_top_actors():
    """Threat actor rankings must contain valid results."""

    actors = get_top_actors(limit=10)

    assert 0 < len(actors) <= 10

    for actor in actors:
        assert actor["attack_id"]
        assert actor["name"]
        assert actor["technique_count"] > 0


def test_invalid_ranking_limit():
    """Ranking functions must reject invalid limits."""

    import pytest

    with pytest.raises(ValueError):
        get_top_techniques(limit=0)

    with pytest.raises(ValueError):
        get_top_actors(limit=0)


def test_actor_profile():
    """A documented actor must have a valid identity technique profile."""

    actors = get_top_actors(limit=1)

    actor_id = actors[0]["attack_id"]

    profile = get_actor_profile(actor_id)

    assert profile is not None
    assert profile["attack_id"] == actor_id
    assert profile["technique_count"] > 0
    assert isinstance(profile["aliases"], list)


def test_unknown_actor():
    """Unknown ATT&CK group IDs must return None."""

    profile = get_actor_profile("G9999")

    assert profile is None


def test_analytics_report():
    """The analytics report must contain its main components."""

    report = generate_analytics_report()

    assert "metrics" in report
    assert "top_techniques" in report
    assert "top_threat_actors" in report
    assert "methodology" in report
    assert "limitations" in report
