
"""HTTP contract tests for threat actor similarity."""

import pytest
from fastapi.testclient import TestClient

from identity_threat_intelligence.api.main import create_app
from identity_threat_intelligence.api.routers.analytics import (
    get_analytics_service,
)
from identity_threat_intelligence.api.validators import (
    ACTOR_ID_MAX_LENGTH,
    ACTOR_ID_PATTERN,
)

SIMILARITY_PATH = "/api/v1/actors/similarity"
PROFILE_PATH = "/api/v1/actors/G0016"


@pytest.fixture
def similarity_data():
    """Return deterministic similarity data without SQLite."""

    return {
        "actor_a": "G0016",
        "actor_b": "G0007",
        "techniques_actor_a": 4,
        "techniques_actor_b": 3,
        "shared_techniques_count": 2,
        "union_techniques_count": 5,
        "shared_techniques": ["T1078", "T1110.003"],
        "similarity_score": 0.4,
    }


@pytest.fixture
def client(similarity_data):
    """Provide an API client with a stub analytics service."""

    class StubAnalyticsService:
        def get_actor_similarity(self, actor_a, actor_b):
            if actor_a not in ("G0016", "G0007"):
                raise ValueError(f"Unknown actor: {actor_a}")

            if actor_b not in ("G0016", "G0007"):
                raise ValueError(f"Unknown actor: {actor_b}")

            return similarity_data

        def get_actor_profile(self, actor_id):
            if actor_id == "G0016":
                return {
                    "attack_id": "G0016",
                    "name": "APT29",
                    "description": "Test actor.",
                    "aliases": ["APT29"],
                    "source": "MITRE ATT&CK",
                    "techniques": [],
                    "technique_count": 0,
                }

            return None

    app = create_app()
    app.dependency_overrides[get_analytics_service] = (
        lambda: StubAnalyticsService()
    )

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


def test_similarity_returns_200(client):
    """Known actors must produce HTTP 200."""

    response = client.get(
        SIMILARITY_PATH,
        params={"actor_a": "G0016", "actor_b": "G0007"},
    )

    assert response.status_code == 200


def test_similarity_preserves_service_response(
    client,
    similarity_data,
):
    """The API must preserve the service data."""

    response = client.get(
        SIMILARITY_PATH,
        params={"actor_a": "G0016", "actor_b": "G0007"},
    )

    assert response.json() == similarity_data


@pytest.mark.parametrize(
    "params",
    [
        {"actor_a": "G0016"},
        {"actor_b": "G0007"},
        {"actor_a": "", "actor_b": "G0007"},
        {"actor_a": "G0016", "actor_b": " "},
        {"actor_a": "G0016 INVALID", "actor_b": "G0007"},
    ],
)
def test_similarity_rejects_invalid_parameters(client, params):
    """Missing or invalid parameters must produce HTTP 422."""

    response = client.get(SIMILARITY_PATH, params=params)

    assert response.status_code == 422


def test_similarity_returns_404_for_unknown_actor(client):
    """An unknown ATT&CK actor must produce HTTP 404."""

    response = client.get(
        SIMILARITY_PATH,
        params={"actor_a": "G0016", "actor_b": "G9999"},
    )

    assert response.status_code == 404
    assert response.json() == {
        "detail": "Threat actor not found"
    }


def test_similarity_rejects_post(client):
    """Similarity must be exposed as a read-only GET endpoint."""

    response = client.post(
        SIMILARITY_PATH,
        params={"actor_a": "G0016", "actor_b": "G0007"},
    )

    assert response.status_code == 405


def test_similarity_does_not_shadow_actor_profile(client):
    """Similarity and actor profile routes must coexist correctly."""

    similarity = client.get(
        SIMILARITY_PATH,
        params={"actor_a": "G0016", "actor_b": "G0007"},
    )
    profile = client.get(PROFILE_PATH)

    assert similarity.status_code == 200
    assert profile.status_code == 200

    assert "similarity_score" in similarity.json()
    assert profile.json()["name"] == "APT29"


def test_similarity_returns_503_when_database_missing():
    """A missing database must produce HTTP 503."""

    class UnavailableAnalyticsService:
        def get_actor_similarity(self, actor_a, actor_b):
            raise FileNotFoundError("/internal/private/database.db")

    app = create_app()
    app.dependency_overrides[get_analytics_service] = (
        lambda: UnavailableAnalyticsService()
    )

    with TestClient(app) as test_client:
        response = test_client.get(
            SIMILARITY_PATH,
            params={"actor_a": "G0016", "actor_b": "G0007"},
        )

    assert response.status_code == 503
    assert response.json() == {
        "detail": "Analytics database unavailable"
    }
    assert "/internal/private/" not in response.text


def test_similarity_openapi_contract(client):
    """OpenAPI must document similarity parameters and responses."""

    response = client.get("/openapi.json")

    assert response.status_code == 200

    operation = response.json()["paths"][
        SIMILARITY_PATH
    ]["get"]

    parameters = {
        item["name"]: item
        for item in operation["parameters"]
    }

    assert set(parameters) == {"actor_a", "actor_b"}

    for parameter in parameters.values():
        assert parameter["in"] == "query"
        assert parameter["required"] is True
        assert parameter["schema"]["pattern"] == ACTOR_ID_PATTERN
        assert parameter["schema"]["minLength"] == ACTOR_ID_MAX_LENGTH
        assert parameter["schema"]["maxLength"] == ACTOR_ID_MAX_LENGTH

    assert {"200", "404", "422", "503"} <= set(
        operation["responses"]
    )

    response_schema = operation["responses"]["200"][
        "content"
    ]["application/json"]["schema"]

    assert response_schema["$ref"] == (
        "#/components/schemas/ActorSimilarityResponse"
    )
