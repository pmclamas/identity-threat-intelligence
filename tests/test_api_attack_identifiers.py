
"""Security regression tests for MITRE ATT&CK API identifiers."""

import pytest
from fastapi.testclient import TestClient

from identity_threat_intelligence.api.main import create_app
from identity_threat_intelligence.api.routers.analytics import (
    get_analytics_service,
)
from identity_threat_intelligence.api.validators import (
    ACTOR_ID_MAX_LENGTH,
    ACTOR_ID_PATTERN,
    TECHNIQUE_ID_MAX_LENGTH,
    TECHNIQUE_ID_PATTERN,
)


class ForbiddenService:
    """Fail if an invalid identifier reaches the analytics service."""

    def __getattr__(self, name):
        def forbidden(*args, **kwargs):
            raise AssertionError(
                "Invalid identifier reached AnalyticsService"
            )

        return forbidden


@pytest.fixture
def client():
    """Provide an API client with an isolated analytics dependency."""

    app = create_app()
    app.dependency_overrides[get_analytics_service] = (
        lambda: ForbiddenService()
    )

    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()


INVALID_IDENTIFIER_CASES = [
    ("/api/v1/actors/G999999", {}),
    ("/api/v1/actors/INVALID", {}),
    (
        "/api/v1/actors/similarity",
        {"actor_a": "G123", "actor_b": "G0016"},
    ),
    (
        "/api/v1/actors/similarity",
        {"actor_a": "G0016", "actor_b": "G999999"},
    ),
    (
        "/api/v1/actors/shared-techniques",
        {"actor_a": "INVALID", "actor_b": "G0007"},
    ),
    (
        "/api/v1/actors/shared-techniques",
        {"actor_a": "G0016", "actor_b": "G0016 INVALID"},
    ),
    ("/api/v1/techniques/T999999/actors", {}),
    ("/api/v1/techniques/INVALID/actors", {}),
    (
        "/api/v1/techniques/cooccurrence",
        {
            "technique_a": "T999999",
            "technique_b": "T1078",
        },
    ),
    (
        "/api/v1/techniques/cooccurrence",
        {
            "technique_a": "T1078",
            "technique_b": "T1110.1234",
        },
    ),
]


@pytest.mark.parametrize(
    ("path", "params"),
    INVALID_IDENTIFIER_CASES,
)
def test_invalid_identifier_rejected_before_service(
    client,
    path,
    params,
):
    """Malformed ATT&CK IDs must be rejected by FastAPI validation."""

    response = client.get(path, params=params)

    assert response.status_code == 422
    assert "detail" in response.json()


IDENTIFIER_SCHEMA_CASES = [
    (
        "/api/v1/actors/similarity",
        "actor_a",
        ACTOR_ID_PATTERN,
        5,
        ACTOR_ID_MAX_LENGTH,
    ),
    (
        "/api/v1/actors/similarity",
        "actor_b",
        ACTOR_ID_PATTERN,
        5,
        ACTOR_ID_MAX_LENGTH,
    ),
    (
        "/api/v1/actors/shared-techniques",
        "actor_a",
        ACTOR_ID_PATTERN,
        5,
        ACTOR_ID_MAX_LENGTH,
    ),
    (
        "/api/v1/actors/shared-techniques",
        "actor_b",
        ACTOR_ID_PATTERN,
        5,
        ACTOR_ID_MAX_LENGTH,
    ),
    (
        "/api/v1/actors/{actor_id}",
        "actor_id",
        ACTOR_ID_PATTERN,
        5,
        ACTOR_ID_MAX_LENGTH,
    ),
    (
        "/api/v1/techniques/cooccurrence",
        "technique_a",
        TECHNIQUE_ID_PATTERN,
        5,
        TECHNIQUE_ID_MAX_LENGTH,
    ),
    (
        "/api/v1/techniques/cooccurrence",
        "technique_b",
        TECHNIQUE_ID_PATTERN,
        5,
        TECHNIQUE_ID_MAX_LENGTH,
    ),
    (
        "/api/v1/techniques/{technique_id}/actors",
        "technique_id",
        TECHNIQUE_ID_PATTERN,
        5,
        TECHNIQUE_ID_MAX_LENGTH,
    ),
]


@pytest.mark.parametrize(
    (
        "path",
        "parameter_name",
        "expected_pattern",
        "minimum_length",
        "maximum_length",
    ),
    IDENTIFIER_SCHEMA_CASES,
)
def test_openapi_identifier_constraints(
    path,
    parameter_name,
    expected_pattern,
    minimum_length,
    maximum_length,
):
    """OpenAPI must document strict ATT&CK identifier constraints."""

    schema = create_app().openapi()
    operation = schema["paths"][path]["get"]

    parameter = next(
        item
        for item in operation["parameters"]
        if item["name"] == parameter_name
    )

    parameter_schema = parameter["schema"]

    assert parameter_schema["pattern"] == expected_pattern
    assert parameter_schema["minLength"] == minimum_length
    assert parameter_schema["maxLength"] == maximum_length
