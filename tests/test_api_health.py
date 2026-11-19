
"""HTTP tests for the FastAPI health endpoint."""

from fastapi.testclient import TestClient

from identity_threat_intelligence.api.main import create_app


def test_health_returns_http_200():
    """The health endpoint must respond successfully."""

    with TestClient(create_app()) as client:
        response = client.get("/health")

    assert response.status_code == 200


def test_health_returns_expected_json():
    """The health response must follow its documented contract."""

    with TestClient(create_app()) as client:
        response = client.get("/health")

    assert response.json() == {
        "status": "ok",
        "service": "identity-threat-intelligence-api",
    }


def test_health_returns_json_content_type():
    """The health response must use JSON."""

    with TestClient(create_app()) as client:
        response = client.get("/health")

    assert response.headers["content-type"] == "application/json"


def test_health_rejects_post():
    """The health endpoint must not accept POST requests."""

    with TestClient(create_app()) as client:
        response = client.post("/health")

    assert response.status_code == 405


def test_openapi_documents_health_endpoint():
    """OpenAPI must document the health route and its response."""

    with TestClient(create_app()) as client:
        response = client.get("/openapi.json")

    assert response.status_code == 200

    schema = response.json()

    assert "/health" in schema["paths"]
    assert "get" in schema["paths"]["/health"]

    operation = schema["paths"]["/health"]["get"]

    assert "200" in operation["responses"]

    health_schema = schema["components"]["schemas"]["HealthResponse"]

    assert "status" in health_schema["properties"]
    assert "service" in health_schema["properties"]


def test_swagger_docs_available():
    """Swagger UI must be available."""

    with TestClient(create_app()) as client:
        response = client.get("/docs")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]