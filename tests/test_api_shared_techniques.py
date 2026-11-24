
"""HTTP contract tests for shared threat actor techniques."""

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


SHARED_PATH = "/api/v1/actors/shared-techniques"
SIMILARITY_PATH = "/api/v1/actors/similarity"
PROFILE_PATH = "/api/v1/actors/G0016"


@pytest.fixture
def shared_data():
    """Provide deterministic shared techniques without SQLite."""

    return [
        {
            "technique_id": "T1078",
            "technique_name": "Valid Accounts",
        },
        {
            "technique_id": "T1110.003",
            "technique_name": "Password Spraying",
        },
    ]


@pytest.fixture
def api_context(shared_data):
    """Provide a client with an isolated analytics service."""

    calls = []

    class StubAnalyticsService:
        def get_shared_techniques(self, actor_a, actor_b):
            calls.append((actor_a, actor_b))

            if "G9999" in (actor_a, actor_b):
                return []

            return shared_data

        def get_actor_similarity(self, actor_a, actor_b):
            return {
                "actor_a": actor_a,
                "actor_b": actor_b,
                "techniques_actor_a": 3,
                "techniques_actor_b": 2,
                "shared_techniques_count": 1,
                "union_techniques_count": 4,
                "shared_techniques": ["T1078"],
                "similarity_score": 0.25,
            }

        def get_actor_profile(self, actor_id):
            if actor_id != "G0016":
                return None

            return {
                "attack_id": "G0016",
                "name": "APT29",
                "description": "Test actor profile.",
                "aliases": ["APT29"],
                "source": "MITRE ATT&CK",
                "techniques": [],
                "technique_count": 0,
            }

    app = create_app()

    app.dependency_overrides[get_analytics_service] = (
        lambda: StubAnalyticsService()
    )

    try:
        with TestClient(app) as client:
            yield client, calls
    finally:
        app.dependency_overrides.clear()


def test_shared_techniques_returns_200(api_context):
    """A valid comparison must produce HTTP 200."""

    client, _ = api_context

    response = client.get(
        SHARED_PATH,
        params={"actor_a": "G0016", "actor_b": "G0007"},
    )

    assert response.status_code == 200


def test_shared_techniques_preserves_service_data(
    api_context,
    shared_data,
):
    """The endpoint must preserve the service response."""

    client, _ = api_context

    response = client.get(
        SHARED_PATH,
        params={"actor_a": "G0016", "actor_b": "G0007"},
    )

    assert response.status_code == 200
    assert response.json() == shared_data
    assert response.headers["content-type"] == "application/json"


def test_shared_techniques_forwards_actor_ids(api_context):
    """Both actor identifiers must reach the analytics service."""

    client, calls = api_context

    response = client.get(
        SHARED_PATH,
        params={"actor_a": "G0016", "actor_b": "G0007"},
    )

    assert response.status_code == 200
    assert calls == [("G0016", "G0007")]


def test_shared_techniques_returns_empty_for_unknown_actor(api_context):
    """An unknown actor must preserve the empty-list contract."""

    client, _ = api_context

    response = client.get(
        SHARED_PATH,
        params={"actor_a": "G0016", "actor_b": "G9999"},
    )

    assert response.status_code == 200
    assert response.json() == []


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
def test_shared_techniques_rejects_invalid_parameters(
    api_context,
    params,
):
    """Missing or invalid actor IDs must produce HTTP 422."""

    client, calls = api_context

    response = client.get(SHARED_PATH, params=params)

    assert response.status_code == 422
    assert calls == []


def test_shared_techniques_rejects_post(api_context):
    """The endpoint must reject POST requests."""

    client, _ = api_context

    response = client.post(SHARED_PATH)

    assert response.status_code == 405


def test_shared_techniques_returns_503_when_database_missing():
    """An unavailable database must produce HTTP 503."""

    class UnavailableAnalyticsService:
        def get_shared_techniques(self, actor_a, actor_b):
            raise FileNotFoundError(
                "/internal/private/database.db"
            )

    app = create_app()

    app.dependency_overrides[get_analytics_service] = (
        lambda: UnavailableAnalyticsService()
    )

    try:
        with TestClient(app) as client:
            response = client.get(
                SHARED_PATH,
                params={
                    "actor_a": "G0016",
                    "actor_b": "G0007",
                },
            )
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 503
    assert response.json() == {
        "detail": "Analytics database unavailable"
    }
    assert "/internal/private/" not in response.text


def test_shared_techniques_does_not_shadow_existing_routes(
    api_context,
):
    """Shared techniques, similarity and profiles must coexist."""

    client, _ = api_context

    shared = client.get(
        SHARED_PATH,
        params={"actor_a": "G0016", "actor_b": "G0007"},
    )

    similarity = client.get(
        SIMILARITY_PATH,
        params={"actor_a": "G0016", "actor_b": "G0007"},
    )

    profile = client.get(PROFILE_PATH)

    assert shared.status_code == 200
    assert similarity.status_code == 200
    assert profile.status_code == 200

    assert isinstance(shared.json(), list)
    assert similarity.json()["similarity_score"] == 0.25
    assert profile.json()["name"] == "APT29"


def test_shared_techniques_openapi_contract(api_context):
    """OpenAPI must document parameters and response schemas."""

    client, _ = api_context

    response = client.get("/openapi.json")

    assert response.status_code == 200

    operation = response.json()["paths"][SHARED_PATH]["get"]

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

    assert {"200", "422", "503"} <= set(
        operation["responses"]
    )

    response_schema = operation["responses"]["200"][
        "content"
    ]["application/json"]["schema"]

    assert response_schema["type"] == "array"
    assert response_schema["items"]["$ref"] == (
        "#/components/schemas/SharedTechniqueItem"
    )
