# apresenta 10 casos de teste de contrato HTTP para o endpoint de perfis de atores de ameaça:
# 3 casos de teste para respostas válidas (200 OK)
# 1 caso de teste para resposta 404 Not Found
# 3 casos de teste para respostas inválidas (422 Unprocessable Entity)
# 1 caso de teste para método HTTP não permitido (405 Method Not Allowed)
# 1 caso de teste para indisponibilidade da base de dados (503 Service Unavailable)
# 1 caso de teste para contrato OpenAPI

"""HTTP contract tests for threat actor profiles."""

import pytest
from fastapi.testclient import TestClient

from identity_threat_intelligence.api.main import create_app
from identity_threat_intelligence.api.routers.analytics import (
    get_analytics_service,
)


ACTOR_PATH = "/api/v1/actors"


@pytest.fixture
def actor_profile():
    """Provide a deterministic actor profile without SQLite."""

    return {
        "attack_id": "G0016",
        "name": "APT29",
        "description": "Test threat actor profile.",
        "aliases": ["APT29", "Cozy Bear"],
        "source": "MITRE ATT&CK",
        "techniques": [
            {
                "attack_id": "T1078",
                "name": "Valid Accounts",
                "tactics": "initial-access, persistence",
            },
            {
                "attack_id": "T1110.003",
                "name": "Password Spraying",
                "tactics": "credential-access",
            },
        ],
        "technique_count": 2,
    }


@pytest.fixture
def client(actor_profile):
    """Create a client with a stub analytics service."""

    class StubAnalyticsService:
        def get_actor_profile(self, actor_id):
            if actor_id == actor_profile["attack_id"]:
                return actor_profile
            return None

    app = create_app()

    app.dependency_overrides[get_analytics_service] = (
        lambda: StubAnalyticsService()
    )

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


def test_actor_profile_returns_200(client):
    """A known actor must return HTTP 200."""

    response = client.get(f"{ACTOR_PATH}/G0016")

    assert response.status_code == 200


def test_actor_profile_preserves_service_response(
    client,
    actor_profile,
):
    """The endpoint must preserve the service profile."""

    response = client.get(f"{ACTOR_PATH}/G0016")

    assert response.json() == actor_profile


def test_actor_profile_returns_json(client):
    """The endpoint must return JSON."""

    response = client.get(f"{ACTOR_PATH}/G0016")

    assert response.headers["content-type"] == "application/json"


def test_actor_profile_returns_404_for_unknown_actor(client):
    """An unknown actor must produce HTTP 404."""

    response = client.get(f"{ACTOR_PATH}/G999999")

    assert response.status_code == 404
    assert response.json() == {
        "detail": "Threat actor not found"
    }


@pytest.mark.parametrize(
    "invalid_actor_id",
    [
        "%20",
        "%20%20%20",
        "G0016%20INVALID",
    ],
)
def test_actor_profile_rejects_invalid_identifier(
    client,
    invalid_actor_id,
):
    """Identifiers containing whitespace must produce HTTP 422."""

    response = client.get(
        f"{ACTOR_PATH}/{invalid_actor_id}"
    )

    assert response.status_code == 422


def test_actor_profile_rejects_post(client):
    """The profile endpoint must reject POST."""

    response = client.post(f"{ACTOR_PATH}/G0016")

    assert response.status_code == 405


def test_actor_profile_returns_503_when_database_missing():
    """An unavailable database must produce HTTP 503."""

    class UnavailableAnalyticsService:
        def get_actor_profile(self, actor_id):
            raise FileNotFoundError(
                "/internal/private/identity_cti.db"
            )

    app = create_app()

    app.dependency_overrides[get_analytics_service] = (
        lambda: UnavailableAnalyticsService()
    )

    with TestClient(app) as test_client:
        response = test_client.get(f"{ACTOR_PATH}/G0016")

    assert response.status_code == 503

    assert response.json() == {
        "detail": "Analytics database unavailable"
    }

    assert "/internal/private/" not in response.text


def test_actor_profile_openapi_contract(client):
    """OpenAPI must describe the path and response schema."""

    response = client.get("/openapi.json")

    assert response.status_code == 200

    operation = response.json()["paths"][
        "/api/v1/actors/{actor_id}"
    ]["get"]

    parameter = next(
        item
        for item in operation["parameters"]
        if item["name"] == "actor_id"
    )

    assert parameter["in"] == "path"
    assert parameter["required"] is True
    assert parameter["schema"]["pattern"] == r"^\S+$"

    assert {"200", "404", "422", "503"} <= set(
        operation["responses"]
    )

    response_schema = operation["responses"]["200"][
        "content"
    ]["application/json"]["schema"]

    assert response_schema["$ref"] == (
        "#/components/schemas/ThreatActorProfileResponse"
    )
