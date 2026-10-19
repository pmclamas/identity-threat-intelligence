"""Tests for the centralized AnalyticsService interface."""

import pytest

from identity_threat_intelligence.analytics.service import (
    AnalyticsService,
)


@pytest.fixture
def service():
    """Return an AnalyticsService instance."""

    return AnalyticsService()


def test_overview_report(service):
    """The service must return the overview report."""

    result = service.get_overview()

    assert isinstance(result, dict)
    assert "metrics" in result


def test_top_actors(service):
    """The service must return a limited actor ranking."""

    result = service.get_top_actors(limit=3)

    assert isinstance(result, list)
    assert len(result) <= 3


def test_top_techniques(service):
    """The service must return a limited technique ranking."""

    result = service.get_top_techniques(limit=3)

    assert isinstance(result, list)
    assert len(result) <= 3


def test_actor_profile(service):
    """Known adversary groups must have a profile."""

    result = service.get_actor_profile("G0016")

    assert isinstance(result, dict)


def test_actor_similarity(service):
    """The service must support actor similarity comparisons."""

    result = service.get_actor_similarity(
        "G0016",
        "G0007",
    )

    assert isinstance(result, dict)


def test_shared_techniques(service):
    """The service must return shared techniques."""

    result = service.get_shared_techniques(
        "G0016",
        "G0007",
    )

    assert isinstance(result, list)


def test_identity_categories(service):
    """The service must expose category analytics."""

    result = service.get_identity_categories()

    assert isinstance(result, dict)
    assert "categories" in result


def test_category_distribution(service):
    """The service must expose category distribution."""

    result = service.get_category_distribution()

    assert isinstance(result, list)


def test_technique_cooccurrence(service):
    """The service must calculate technique co-occurrence."""

    result = service.get_technique_cooccurrence(
        "T1078",
        "T1110.003",
    )

    assert result["shared_actor_count"] == 6


def test_default_hierarchy_mode(service):
    """The service must use different-family filtering by default."""

    result = service.get_top_cooccurrences(
        limit=10,
    )

    assert all(
        pair["hierarchy"] == "different_families"
        for pair in result
    )


def test_invalid_limit(service):
    """Invalid limits must raise ValueError."""

    with pytest.raises(ValueError):
        service.get_top_actors(limit=0)


def test_invalid_identifier(service):
    """Empty ATT&CK identifiers must be rejected."""

    with pytest.raises(ValueError):
        service.get_actor_profile("")


def test_invalid_hierarchy_mode(service):
    """Invalid hierarchy modes must be rejected."""

    with pytest.raises(ValueError):
        service.get_top_cooccurrences(
            hierarchy_mode="invalid",
        )


def test_full_report_structure(service):
    """The consolidated report must contain all major sections."""

    report = service.get_full_report()

    expected_sections = {
        "project",
        "report_type",
        "version",
        "overview",
        "shared_techniques",
        "identity_categories",
        "cooccurrence",
        "limitations",
    }

    assert expected_sections <= set(report)


def test_full_report_json_serializable(service):
    """The consolidated report must support JSON serialization."""

    import json

    report = service.get_full_report()

    serialized = json.dumps(report)

    assert isinstance(serialized, str)
    assert len(serialized) > 0
