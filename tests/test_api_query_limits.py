
"""Tests for API query limits and service validation."""

import pytest
from fastapi.testclient import TestClient

from identity_threat_intelligence.analytics.service import (
    AnalyticsService,
    MAX_QUERY_LIMIT,
)
from identity_threat_intelligence.api.main import create_app
from identity_threat_intelligence.api.routers.analytics import (
    get_analytics_service,
)


LIMITED_PARAMETERS = [
    ("/api/v1/analytics/top-techniques", "limit"),
    ("/api/v1/analytics/top-actors", "limit"),
    ("/api/v1/actors/similar-pairs", "limit"),
    ("/api/v1/actors/similar-pairs", "min_shared"),
    ("/api/v1/techniques/top-cooccurrences", "limit"),
    ("/api/v1/techniques/top-cooccurrences", "min_shared"),
]


@pytest.fixture
def api_context():
    """Provide an isolated API client and record service calls."""

    calls = []

    class StubAnalyticsService:
        def get_top_techniques(self, limit=10):
            calls.append(("top_techniques", limit))
            return []

        def get_top_actors(self, limit=10):
            calls.append(("top_actors", limit))
            return []

        def get_similar_actor_pairs(
            self,
            limit=10,
            min_shared=2,
        ):
            calls.append(("similar_pairs", limit, min_shared))
            return []

        def get_top_cooccurrences(
            self,
            limit=10,
            min_shared=2,
            hierarchy_mode="different_families",
        ):
            calls.append(
                ("top_cooccurrences", limit, min_shared)
            )
            return []

    app = create_app()
    app.dependency_overrides[get_analytics_service] = (
        lambda: StubAnalyticsService()
    )

    try:
        with TestClient(app) as client:
            yield client, calls
    finally:
        app.dependency_overrides.clear()


@pytest.mark.parametrize(
    ("path", "parameter"),
    LIMITED_PARAMETERS,
)
def test_query_limit_accepts_maximum(
    api_context,
    path,
    parameter,
):
    """Maximum supported values must be accepted."""

    client, calls = api_context

    response = client.get(
        path,
        params={parameter: MAX_QUERY_LIMIT},
    )

    assert response.status_code == 200
    assert response.json() == []
    assert len(calls) == 1


@pytest.mark.parametrize(
    ("path", "parameter"),
    LIMITED_PARAMETERS,
)
def test_query_limit_rejects_above_maximum(
    api_context,
    path,
    parameter,
):
    """Oversized values must be rejected before service calls."""

    client, calls = api_context

    response = client.get(
        path,
        params={parameter: MAX_QUERY_LIMIT + 1},
    )

    assert response.status_code == 422
    assert calls == []


@pytest.mark.parametrize(
    ("path", "parameter"),
    LIMITED_PARAMETERS,
)
def test_query_limit_openapi_constraints(
    api_context,
    path,
    parameter,
):
    """OpenAPI must document both query boundaries."""

    client, _ = api_context

    response = client.get("/openapi.json")

    assert response.status_code == 200

    operation = response.json()["paths"][path]["get"]

    parameters = {
        item["name"]: item
        for item in operation["parameters"]
    }

    schema = parameters[parameter]["schema"]

    assert schema["minimum"] == 1
    assert schema["maximum"] == MAX_QUERY_LIMIT


@pytest.mark.parametrize(
    "value",
    [1, MAX_QUERY_LIMIT],
)
def test_service_accepts_valid_boundaries(value):
    """The service must accept the supported boundaries."""

    AnalyticsService._validate_limit(value)


@pytest.mark.parametrize(
    "value",
    [0, -1, 101, True, "10", 1.5],
)
def test_service_rejects_invalid_limits(value):
    """The service must reject invalid and excessive limits."""

    with pytest.raises(ValueError):
        AnalyticsService._validate_limit(value)
