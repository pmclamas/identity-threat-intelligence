# Acrescenta 10 testes, incluindo dois cenários parametrizados para identificadores inválidos.
"""HTTP contract tests for actors associated with ATT&CK techniques."""

import pytest
from fastapi.testclient import TestClient

from identity_threat_intelligence.api.main import create_app
from identity_threat_intelligence.api.routers.analytics import (
    get_analytics_service,
)
from identity_threat_intelligence.api.validators import (
    TECHNIQUE_ID_MAX_LENGTH,
    TECHNIQUE_ID_PATTERN,
)


TECHNIQUE_PATH = "/api/v1/techniques/{technique_id}/actors"
SHARED_PATH = "/api/v1/actors/shared-techniques"


@pytest.fixture
def actor_data():
    """Provide deterministic threat actor associations."""

    return [
        {
            "actor_id": "G0016",
            "actor_name": "APT29",
        },
        {
            "actor_id": "G0007",
            "actor_name": "APT28",
        },
    ]


@pytest.fixture
def api_context(actor_data):
    """Create an API client with a simulated analytics service."""

    calls = []

    class StubAnalyticsService:
        def get_actors_by_technique(self, technique_id):
            calls.append(technique_id)

            if technique_id == "T9999":
                return []

            return actor_data

        def get_shared_techniques(self, actor_a, actor_b):
            return [
                {
                    "technique_id": "T1078",
                    "technique_name": "Valid Accounts",
                }
            ]

    app = create_app()

    app.dependency_overrides[get_analytics_service] = (
        lambda: StubAnalyticsService()
    )

    try:
        with TestClient(app) as client:
            yield client, calls
    finally:
        app.dependency_overrides.clear()


def test_actors_by_technique_returns_200(api_context):
    """A valid technique request must return HTTP 200."""

    client, _ = api_context

    response = client.get("/api/v1/techniques/T1078/actors")

    assert response.status_code == 200


def test_actors_by_technique_preserves_service_data(
    api_context,
    actor_data,
):
    """The HTTP response must preserve the service data."""

    client, _ = api_context

    response = client.get("/api/v1/techniques/T1078/actors")

    assert response.status_code == 200
    assert response.json() == actor_data
    assert response.headers["content-type"] == "application/json"


def test_actors_by_technique_forwards_identifier(api_context):
    """The technique identifier must reach the analytics service."""

    client, calls = api_context

    response = client.get(
        "/api/v1/techniques/T1110.003/actors"
    )

    assert response.status_code == 200
    assert calls == ["T1110.003"]


def test_unknown_technique_returns_empty_list(api_context):
    """Unknown techniques must preserve the empty-list contract."""

    client, calls = api_context

    response = client.get(
        "/api/v1/techniques/T9999/actors"
    )

    assert response.status_code == 200
    assert response.json() == []
    assert calls == ["T9999"]


@pytest.mark.parametrize(
    "technique_id",
    [
        "INVALID%20ID",
        "%20",
    ],
)
def test_invalid_technique_identifier_returns_422(
    api_context,
    technique_id,
):
    """Whitespace in technique identifiers must be rejected."""

    client, calls = api_context

    response = client.get(
        f"/api/v1/techniques/{technique_id}/actors"
    )

    assert response.status_code == 422
    assert calls == []


def test_actors_by_technique_rejects_post(api_context):
    """The read-only endpoint must reject POST."""

    client, _ = api_context

    response = client.post(
        "/api/v1/techniques/T1078/actors"
    )

    assert response.status_code == 405


def test_actors_by_technique_returns_503_when_database_missing():
    """An unavailable database must produce HTTP 503."""

    class UnavailableAnalyticsService:
        def get_actors_by_technique(self, technique_id):
            raise FileNotFoundError(
                "/internal/private/identity.db"
            )

    app = create_app()

    app.dependency_overrides[get_analytics_service] = (
        lambda: UnavailableAnalyticsService()
    )

    try:
        with TestClient(app) as client:
            response = client.get(
                "/api/v1/techniques/T1078/actors"
            )
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 503
    assert response.json() == {
        "detail": "Analytics database unavailable"
    }
    assert "/internal/private/" not in response.text


def test_actors_by_technique_openapi_contract(api_context):
    """OpenAPI must document the path parameter and responses."""

    client, _ = api_context

    response = client.get("/openapi.json")

    assert response.status_code == 200

    operation = response.json()["paths"][TECHNIQUE_PATH]["get"]

    parameters = {
        parameter["name"]: parameter
        for parameter in operation["parameters"]
    }

    assert set(parameters) == {"technique_id"}
    assert parameters["technique_id"]["in"] == "path"
    assert parameters["technique_id"]["required"] is True
    technique_parameter = next(
        parameter
        for parameter in operation["parameters"]
        if parameter["name"] == "technique_id"
)

    assert technique_parameter["schema"]["pattern"] == TECHNIQUE_ID_PATTERN
    assert technique_parameter["schema"]["minLength"] == 5
    assert technique_parameter["schema"]["maxLength"] == TECHNIQUE_ID_MAX_LENGTH

    assert {"200", "422", "503"} <= set(
        operation["responses"]
    )

    response_schema = operation["responses"]["200"][
        "content"
    ]["application/json"]["schema"]

    assert response_schema["type"] == "array"
    assert response_schema["items"]["$ref"] == (
        "#/components/schemas/TechniqueActorItem"
    )


def test_actors_by_technique_coexists_with_shared_techniques(
    api_context,
):
    """The new techniques router must not disrupt actor routes."""

    client, _ = api_context

    actors_response = client.get(
        "/api/v1/techniques/T1078/actors"
    )

    shared_response = client.get(
        SHARED_PATH,
        params={
            "actor_a": "G0016",
            "actor_b": "G0007",
        },
    )

    assert actors_response.status_code == 200
    assert shared_response.status_code == 200

    assert actors_response.json()[0]["actor_id"] == "G0016"
    assert shared_response.json()[0]["technique_id"] == "T1078"
