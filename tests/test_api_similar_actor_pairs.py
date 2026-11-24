# Acrescenta 13 casos de teste, incluindo 4 cenários parametrizados para valores inválidos.
"""HTTP contract tests for similar threat actor pairs."""

import pytest
from fastapi.testclient import TestClient

from identity_threat_intelligence.api.main import create_app
from identity_threat_intelligence.api.routers.analytics import (
    get_analytics_service,
)


PAIRS_PATH = "/api/v1/actors/similar-pairs"
SIMILARITY_PATH = "/api/v1/actors/similarity"
PROFILE_PATH = "/api/v1/actors/G0016"


@pytest.fixture
def pair_data():
    """Provide deterministic similarity pairs without SQLite."""

    return [
        {
            "actor_a": "G0016",
            "actor_b": "G0007",
            "shared_techniques_count": 3,
            "shared_techniques": [
                "T1078",
                "T1110.001",
                "T1110.003",
            ],
            "similarity_score": 0.6,
        },
        {
            "actor_a": "G0016",
            "actor_b": "G1015",
            "shared_techniques_count": 2,
            "shared_techniques": [
                "T1078",
                "T1078.004",
            ],
            "similarity_score": 0.4,
        },
    ]


@pytest.fixture
def api_context(pair_data):
    """Create an API client with an isolated analytics service."""

    calls = []

    class StubAnalyticsService:
        def get_similar_actor_pairs(
            self,
            limit=10,
            min_shared=2,
        ):
            calls.append((limit, min_shared))

            matches = [
                pair
                for pair in pair_data
                if pair["shared_techniques_count"] >= min_shared
            ]

            return matches[:limit]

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


def test_similar_pairs_returns_200(api_context):
    """The endpoint must return HTTP 200."""

    client, _ = api_context

    response = client.get(PAIRS_PATH)

    assert response.status_code == 200


def test_similar_pairs_preserves_service_response(
    api_context,
    pair_data,
):
    """The API must preserve the service response."""

    client, _ = api_context

    response = client.get(PAIRS_PATH)

    assert response.status_code == 200
    assert response.json() == pair_data
    assert response.headers["content-type"] == "application/json"


def test_similar_pairs_uses_default_parameters(api_context):
    """The default parameters must reach the service."""

    client, calls = api_context

    response = client.get(PAIRS_PATH)

    assert response.status_code == 200
    assert calls == [(10, 2)]


def test_similar_pairs_respects_filters(api_context):
    """The endpoint must forward limit and min_shared."""

    client, calls = api_context

    response = client.get(
        PAIRS_PATH,
        params={"limit": 1, "min_shared": 3},
    )

    assert response.status_code == 200
    assert calls == [(1, 3)]

    pairs = response.json()

    assert len(pairs) == 1
    assert pairs[0]["shared_techniques_count"] == 3


def test_similar_pairs_returns_empty_list(api_context):
    """No matching pairs must produce an empty JSON list."""

    client, _ = api_context

    response = client.get(
        PAIRS_PATH,
        params={"min_shared": 100},
    )

    assert response.status_code == 200
    assert response.json() == []


@pytest.mark.parametrize(
    "params",
    [
        {"limit": 0},
        {"limit": "abc"},
        {"min_shared": 0},
        {"min_shared": "abc"},
    ],
)
def test_similar_pairs_rejects_invalid_parameters(
    api_context,
    params,
):
    """Invalid parameters must produce HTTP 422."""

    client, calls = api_context

    response = client.get(PAIRS_PATH, params=params)

    assert response.status_code == 422
    assert calls == []


def test_similar_pairs_rejects_post(api_context):
    """The endpoint must reject POST requests."""

    client, _ = api_context

    response = client.post(PAIRS_PATH)

    assert response.status_code == 405


def test_similar_pairs_returns_503_when_database_missing():
    """Database unavailability must produce HTTP 503."""

    class UnavailableAnalyticsService:
        def get_similar_actor_pairs(
            self,
            limit=10,
            min_shared=2,
        ):
            raise FileNotFoundError(
                "/internal/private/database.db"
            )

    app = create_app()

    app.dependency_overrides[get_analytics_service] = (
        lambda: UnavailableAnalyticsService()
    )

    try:
        with TestClient(app) as client:
            response = client.get(PAIRS_PATH)
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 503
    assert response.json() == {
        "detail": "Analytics database unavailable"
    }
    assert "/internal/private/" not in response.text


def test_similar_pairs_does_not_shadow_existing_routes(
    api_context,
):
    """All three actor endpoints must remain accessible."""

    client, _ = api_context

    pairs = client.get(PAIRS_PATH)

    similarity = client.get(
        SIMILARITY_PATH,
        params={
            "actor_a": "G0016",
            "actor_b": "G0007",
        },
    )

    profile = client.get(PROFILE_PATH)

    assert pairs.status_code == 200
    assert similarity.status_code == 200
    assert profile.status_code == 200

    assert isinstance(pairs.json(), list)
    assert similarity.json()["similarity_score"] == 0.25
    assert profile.json()["name"] == "APT29"


def test_similar_pairs_openapi_contract(api_context):
    """OpenAPI must describe the parameters and responses."""

    client, _ = api_context

    response = client.get("/openapi.json")

    assert response.status_code == 200

    operation = response.json()["paths"][
        PAIRS_PATH
    ]["get"]

    parameters = {
        item["name"]: item
        for item in operation["parameters"]
    }

    assert set(parameters) == {"limit", "min_shared"}

    for name, default in (
        ("limit", 10),
        ("min_shared", 2),
    ):
        parameter = parameters[name]

        assert parameter["in"] == "query"
        assert parameter["required"] is False
        assert parameter["schema"]["minimum"] == 1
        assert parameter["schema"]["default"] == default

    assert {"200", "422", "503"} <= set(
        operation["responses"]
    )

    response_schema = operation["responses"]["200"][
        "content"
    ]["application/json"]["schema"]

    assert response_schema["type"] == "array"
    assert response_schema["items"]["$ref"] == (
        "#/components/schemas/SimilarActorPair"
    )


def test_similar_pairs_rejects_min_shared_above_maximum(
    api_context,
):
    """Values above the supported limit must return HTTP 422."""

    client, calls = api_context

    response = client.get(
        PAIRS_PATH,
        params={"min_shared": 101},
    )

    assert response.status_code == 422
    assert calls == []
