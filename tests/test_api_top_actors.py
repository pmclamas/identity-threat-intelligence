# Contém 10 testes de contrato HTTP para o endpoint de top threat actors.
# Cobre respostas válidas, integridade dos dados, parâmetro 'limit', métodos HTTP não permitidos, indisponibilidade da base de dados e contrato OpenAPI.

"""HTTP contract tests for the top threat actors endpoint."""

import pytest
from fastapi.testclient import TestClient

from identity_threat_intelligence.api.main import create_app
from identity_threat_intelligence.api.routers.analytics import (
    get_analytics_service,
)


@pytest.fixture
def actor_data():
    """Provide deterministic ATT&CK threat actor ranking data."""

    return [
        {
            "attack_id": "G0016",
            "name": "APT29",
            "technique_count": 5,
        },
        {
            "attack_id": "G0007",
            "name": "APT28",
            "technique_count": 3,
        },
        {
            "attack_id": "G1015",
            "name": "Scattered Spider",
            "technique_count": 2,
        },
    ]


@pytest.fixture
def client(actor_data):
    """Create an API client with a stub analytics service."""

    class StubAnalyticsService:
        def get_top_actors(self, limit=10):
            return actor_data[:limit]

    app = create_app()

    app.dependency_overrides[get_analytics_service] = (
        lambda: StubAnalyticsService()
    )

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


def test_top_actors_returns_200(client):
    """The endpoint must return HTTP 200."""

    response = client.get("/api/v1/analytics/top-actors")

    assert response.status_code == 200


def test_top_actors_returns_expected_data(client, actor_data):
    """The endpoint must preserve the analytics service response."""

    response = client.get("/api/v1/analytics/top-actors")

    assert response.json() == actor_data


def test_top_actors_respects_limit(client):
    """The endpoint must respect the requested result limit."""

    response = client.get(
        "/api/v1/analytics/top-actors",
        params={"limit": 2},
    )

    assert response.status_code == 200
    assert len(response.json()) == 2
    assert response.json()[0]["attack_id"] == "G0016"


@pytest.mark.parametrize(
    "invalid_limit",
    ["0", "-1", "abc", "1.5"],
)
def test_top_actors_rejects_invalid_limit(
    client,
    invalid_limit,
):
    """Invalid limits must produce HTTP 422."""

    response = client.get(
        "/api/v1/analytics/top-actors",
        params={"limit": invalid_limit},
    )

    assert response.status_code == 422


def test_top_actors_rejects_post(client):
    """The endpoint must reject unsupported HTTP methods."""

    response = client.post("/api/v1/analytics/top-actors")

    assert response.status_code == 405


def test_top_actors_returns_503_when_database_missing():
    """Database unavailability must produce HTTP 503."""

    class UnavailableAnalyticsService:
        def get_top_actors(self, limit=10):
            raise FileNotFoundError(
                "/internal/private/database.db"
            )

    app = create_app()

    app.dependency_overrides[get_analytics_service] = (
        lambda: UnavailableAnalyticsService()
    )

    with TestClient(app) as test_client:
        response = test_client.get(
            "/api/v1/analytics/top-actors"
        )

    assert response.status_code == 503

    assert response.json() == {
        "detail": "Analytics database unavailable"
    }

    assert "/internal/private/" not in response.text


def test_top_actors_openapi_contract(client):
    """OpenAPI must document query parameters and responses."""

    response = client.get("/openapi.json")

    assert response.status_code == 200

    operation = response.json()["paths"][
        "/api/v1/analytics/top-actors"
    ]["get"]

    limit_parameter = next(
        parameter
        for parameter in operation["parameters"]
        if parameter["name"] == "limit"
    )

    assert limit_parameter["in"] == "query"
    assert limit_parameter["required"] is False
    assert limit_parameter["schema"]["minimum"] == 1
    assert limit_parameter["schema"]["default"] == 10

    assert {"200", "422", "503"} <= set(
        operation["responses"]
    )

    response_schema = operation["responses"]["200"][
        "content"
    ]["application/json"]["schema"]

    assert response_schema["type"] == "array"
    assert response_schema["items"]["$ref"] == (
        "#/components/schemas/TopThreatActor"
    )
