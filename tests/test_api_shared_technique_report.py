# Acrescenta 10 testes HTTP, cobrindo o contrato de resposta, integração com o serviço, preservação de dados, tratemento de erros e documentação OpenAPI.
"""HTTP contract tests for the shared technique analytics report."""

import pytest
from fastapi.testclient import TestClient

from identity_threat_intelligence.api.main import create_app
from identity_threat_intelligence.api.routers.analytics import (
    get_analytics_service,
)


REPORT_PATH = "/api/v1/analytics/shared-techniques"


@pytest.fixture
def report_data():
    """Provide a deterministic report without using SQLite."""

    return {
        "analysis": "Shared Identity Techniques",
        "source": "MITRE ATT&CK Enterprise",
        "total_techniques": 3,
        "techniques_with_multiple_actors": 1,
        "techniques_with_one_actor": 1,
        "techniques_without_actors": 1,
        "technique_distribution": [
            {
                "technique_id": "T1078",
                "technique_name": "Valid Accounts",
                "actor_count": 2,
            },
            {
                "technique_id": "T1098.005",
                "technique_name": "Device Registration",
                "actor_count": 1,
            },
            {
                "technique_id": "T1550",
                "technique_name": "Use Alternate Authentication Material",
                "actor_count": 0,
            },
        ],
        "single_actor_techniques": [
            {
                "technique_id": "T1098.005",
                "technique_name": "Device Registration",
                "actor_id": "G0016",
                "actor_name": "APT29",
            },
        ],
        "limitations": [
            "Associations represent documented ATT&CK relationships.",
            "Single-actor associations do not imply exclusivity.",
        ],
    }


@pytest.fixture
def api_context(report_data):
    """Create a client with an isolated analytics service."""

    calls = []

    class StubAnalyticsService:
        def get_shared_technique_report(self):
            calls.append("get_shared_technique_report")
            return report_data

    app = create_app()

    app.dependency_overrides[get_analytics_service] = (
        lambda: StubAnalyticsService()
    )

    try:
        with TestClient(app) as client:
            yield client, calls
    finally:
        app.dependency_overrides.clear()


def test_shared_technique_report_returns_200(api_context):
    """The report endpoint must return HTTP 200."""

    client, _ = api_context

    response = client.get(REPORT_PATH)

    assert response.status_code == 200


def test_shared_technique_report_preserves_service_data(
    api_context,
    report_data,
):
    """The response must preserve the complete service report."""

    client, _ = api_context

    response = client.get(REPORT_PATH)

    assert response.status_code == 200
    assert response.json() == report_data
    assert response.headers["content-type"] == "application/json"


def test_shared_technique_report_calls_service(api_context):
    """The endpoint must delegate to the analytics service."""

    client, calls = api_context

    response = client.get(REPORT_PATH)

    assert response.status_code == 200
    assert calls == ["get_shared_technique_report"]


def test_shared_technique_report_preserves_zero_actor_techniques(
    api_context,
):
    """Techniques without actors must remain in the distribution."""

    client, _ = api_context

    response = client.get(REPORT_PATH)

    assert response.status_code == 200

    empty_techniques = [
        item["technique_id"]
        for item in response.json()["technique_distribution"]
        if item["actor_count"] == 0
    ]

    assert empty_techniques == ["T1550"]


def test_shared_technique_report_preserves_single_actor_entries(
    api_context,
):
    """Single-actor associations must retain actor identifiers."""

    client, _ = api_context

    response = client.get(REPORT_PATH)

    assert response.status_code == 200

    entries = response.json()["single_actor_techniques"]

    assert entries == [
        {
            "technique_id": "T1098.005",
            "technique_name": "Device Registration",
            "actor_id": "G0016",
            "actor_name": "APT29",
        }
    ]


def test_shared_technique_report_counts_are_consistent(api_context):
    """Technique classification counts must sum to the total."""

    client, _ = api_context

    response = client.get(REPORT_PATH)

    assert response.status_code == 200

    report = response.json()

    assert (
        report["techniques_with_multiple_actors"]
        + report["techniques_with_one_actor"]
        + report["techniques_without_actors"]
        == report["total_techniques"]
    )

    assert len(report["technique_distribution"]) == (
        report["total_techniques"]
    )


def test_shared_technique_report_rejects_post(api_context):
    """The read-only endpoint must reject POST requests."""

    client, _ = api_context

    response = client.post(REPORT_PATH)

    assert response.status_code == 405


def test_shared_technique_report_returns_503_when_database_missing():
    """An unavailable database must return a generic HTTP 503."""

    class UnavailableAnalyticsService:
        def get_shared_technique_report(self):
            raise FileNotFoundError(
                "/internal/private/identity.db"
            )

    app = create_app()

    app.dependency_overrides[get_analytics_service] = (
        lambda: UnavailableAnalyticsService()
    )

    try:
        with TestClient(app) as client:
            response = client.get(REPORT_PATH)
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 503

    assert response.json() == {
        "detail": "Analytics database unavailable"
    }

    assert "/internal/private/" not in response.text


def test_shared_technique_report_openapi_contract(api_context):
    """OpenAPI must document the report response schema."""

    client, _ = api_context

    response = client.get("/openapi.json")

    assert response.status_code == 200

    operation = response.json()["paths"][REPORT_PATH]["get"]

    assert {"200", "503"} <= set(
        operation["responses"]
    )

    response_schema = operation["responses"]["200"][
        "content"
    ]["application/json"]["schema"]

    assert response_schema["$ref"] == (
        "#/components/schemas/SharedTechniqueReportResponse"
    )


def test_shared_technique_report_has_no_query_parameters(
    api_context,
):
    """The consolidated report must not require query parameters."""

    client, _ = api_context

    response = client.get("/openapi.json")

    assert response.status_code == 200

    operation = response.json()["paths"][REPORT_PATH]["get"]

    assert operation.get("parameters", []) == []
