
"""HTTP contract tests for the analytics overview endpoint."""

import pytest

from fastapi.testclient import TestClient

from identity_threat_intelligence.api.main import create_app
from identity_threat_intelligence.api.routers.analytics import (
    get_analytics_service,
)


@pytest.fixture
def overview_report():
    """Return a deterministic analytics overview without SQLite."""

    return {
        "project": "Identity Threat Intelligence Analytics Platform",
        "data_source": "MITRE ATT&CK Enterprise",
        "metrics": {
            "total_techniques": 2,
            "total_threat_actors": 1,
            "total_relationships": 1,
            "distinct_actor_technique_pairs": 1,
            "techniques_with_actors": 1,
            "actors_with_techniques": 1,
            "technique_coverage_percent": 50.0,
            "actor_coverage_percent": 100.0,
            "average_techniques_per_actor": 1.0,
        },
        "top_techniques": [
            {
                "attack_id": "T1078",
                "name": "Valid Accounts",
                "actor_count": 1,
            },
        ],
        "top_threat_actors": [
            {
                "attack_id": "G0016",
                "name": "APT29",
                "technique_count": 1,
            },
        ],
        "methodology": {
            "technique_ranking": "Distinct documented groups.",
            "actor_ranking": "Distinct selected techniques.",
        },
        "limitations": [
            "Test dataset only.",
        ],
    }


@pytest.fixture
def client(overview_report):
    """Create an HTTP client with a stub analytics service."""

    class StubAnalyticsService:
        def get_overview(self):
            return overview_report

    app = create_app()

    app.dependency_overrides[get_analytics_service] = (
        lambda: StubAnalyticsService()
    )

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


def test_overview_returns_http_200(client):
    """The analytics endpoint must respond successfully."""

    response = client.get("/api/v1/analytics/overview")

    assert response.status_code == 200


def test_overview_preserves_service_response(
    client,
    overview_report,
):
    """The HTTP response must preserve the service data."""

    response = client.get("/api/v1/analytics/overview")

    assert response.json() == overview_report


def test_overview_returns_json(client):
    """The endpoint must return JSON."""

    response = client.get("/api/v1/analytics/overview")

    assert response.headers["content-type"] == "application/json"


def test_overview_rejects_post(client):
    """The read-only endpoint must reject POST."""

    response = client.post("/api/v1/analytics/overview")

    assert response.status_code == 405


def test_overview_openapi_contract(client):
    """OpenAPI must reference the expected response schema."""

    response = client.get("/openapi.json")

    assert response.status_code == 200

    schema = response.json()

    operation = schema["paths"][
        "/api/v1/analytics/overview"
    ]["get"]

    response_schema = operation["responses"]["200"][
        "content"
    ]["application/json"]["schema"]

    assert response_schema["$ref"] == (
        "#/components/schemas/AnalyticsOverviewResponse"
    )

def test_overview_returns_503_when_database_is_missing():
    """A missing analytics database must produce HTTP 503."""

    class UnavailableAnalyticsService:
        def get_overview(self):
            raise FileNotFoundError(
                "/internal/path/identity_threat_intelligence.db"
            )

    app = create_app()

    app.dependency_overrides[get_analytics_service] = (
        lambda: UnavailableAnalyticsService()
    )

    with TestClient(app) as test_client:
        response = test_client.get(
            "/api/v1/analytics/overview"
        )

    assert response.status_code == 503

    assert response.json() == {
        "detail": "Analytics database unavailable"
    }

    assert "/internal/path/" not in response.text