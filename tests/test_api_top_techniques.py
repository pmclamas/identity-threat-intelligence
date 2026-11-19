# Acrescenta 10 casos de teste:
# 3 para respostas válidas (200 OK)
# 4 para limites inválidos (422 Unprocessable Entity)
# 1 para método não permitido (405 Method Not Allowed)
# 1 para indisponibilidade da base de dados (503 Service Unavailable)
# 1 para contrato OpenAPI (verificação de parâmetros e respostas)

"""HTTP contract tests for the top techniques endpoint."""

import pytest
from fastapi.testclient import TestClient

from identity_threat_intelligence.api.main import create_app
from identity_threat_intelligence.api.routers.analytics import (
    get_analytics_service,
)


@pytest.fixture
def technique_data():
    """Provide deterministic ATT&CK technique ranking data."""
    return [
        {
            "attack_id": "T1078",
            "name": "Valid Accounts",
            "actor_count": 5,
        },
        {
            "attack_id": "T1555.003",
            "name": "Credentials from Web Browsers",
            "actor_count": 3,
        },
        {
            "attack_id": "T1110",
            "name": "Brute Force",
            "actor_count": 2,
        },
    ]


@pytest.fixture
def client(technique_data):
    """Create an API client with a stub analytics service."""

    class StubAnalyticsService:
        def get_top_techniques(self, limit=10):
            return technique_data[:limit]

    app = create_app()
    app.dependency_overrides[get_analytics_service] = (
        lambda: StubAnalyticsService()
    )

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


def test_top_techniques_returns_200(client):
    """The endpoint must return HTTP 200."""
    response = client.get("/api/v1/analytics/top-techniques")

    assert response.status_code == 200


def test_top_techniques_returns_expected_data(
    client,
    technique_data,
):
    """The endpoint must preserve the service response."""
    response = client.get("/api/v1/analytics/top-techniques")

    assert response.json() == technique_data


def test_top_techniques_respects_limit(client):
    """The endpoint must pass limit to the service."""
    response = client.get(
        "/api/v1/analytics/top-techniques",
        params={"limit": 2},
    )

    assert response.status_code == 200
    assert len(response.json()) == 2
    assert response.json()[0]["attack_id"] == "T1078"


@pytest.mark.parametrize(
    "invalid_limit",
    ["0", "-1", "abc", "1.5"],
)
def test_top_techniques_rejects_invalid_limit(
    client,
    invalid_limit,
):
    """Invalid limits must produce HTTP 422."""
    response = client.get(
        "/api/v1/analytics/top-techniques",
        params={"limit": invalid_limit},
    )

    assert response.status_code == 422


def test_top_techniques_rejects_post(client):
    """The endpoint must not allow POST."""
    response = client.post("/api/v1/analytics/top-techniques")

    assert response.status_code == 405


def test_top_techniques_returns_503_when_database_missing():
    """An unavailable database must produce HTTP 503."""

    class UnavailableAnalyticsService:
        def get_top_techniques(self, limit=10):
            raise FileNotFoundError("/internal/private/database.db")

    app = create_app()
    app.dependency_overrides[get_analytics_service] = (
        lambda: UnavailableAnalyticsService()
    )

    with TestClient(app) as test_client:
        response = test_client.get(
            "/api/v1/analytics/top-techniques"
        )

    assert response.status_code == 503
    assert response.json() == {
        "detail": "Analytics database unavailable"
    }
    assert "/internal/private/" not in response.text


def test_top_techniques_openapi_contract(client):
    """OpenAPI must document parameters and responses."""
    response = client.get("/openapi.json")

    assert response.status_code == 200

    operation = response.json()["paths"][
        "/api/v1/analytics/top-techniques"
    ]["get"]

    parameters = operation["parameters"]

    limit_parameter = next(
        parameter
        for parameter in parameters
        if parameter["name"] == "limit"
    )

    assert limit_parameter["schema"]["minimum"] == 1
    assert limit_parameter["schema"]["default"] == 10
    assert set(("200", "422", "503")) <= set(
        operation["responses"]
    )
