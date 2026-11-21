# Acrescenta 12 casos de teste, incluindo casos parametrizados.

"""HTTP contract tests for identity attack categories."""

import pytest
from fastapi.testclient import TestClient

from identity_threat_intelligence.api.main import create_app
from identity_threat_intelligence.api.routers.analytics import (
    get_analytics_service,
)


REPORT_PATH = "/api/v1/analytics/identity-categories"
DISTRIBUTION_PATH = "/api/v1/analytics/category-distribution"


@pytest.fixture
def category_report():
    """Provide deterministic category analytics without SQLite."""

    return {
        "analysis": "Identity Attack Categories",
        "taxonomy": "Project-defined identity threat taxonomy",
        "coverage": {
            "total_techniques": 2,
            "classified_techniques": 2,
            "total_mappings": 2,
            "missing_techniques": [],
            "unknown_techniques": [],
            "valid": True,
        },
        "categories": [
            {
                "category_id": "ACCOUNT_ABUSE",
                "category_name": "Account Abuse",
                "technique_count": 2,
                "actor_count": 3,
            },
            {
                "category_id": "IDENTITY_DISCOVERY",
                "category_name": "Identity Discovery",
                "technique_count": 0,
                "actor_count": 0,
            },
        ],
        "limitations": [
            "Categories are project-defined, not official ATT&CK labels.",
            "Techniques may belong to multiple categories.",
        ],
    }


@pytest.fixture
def client(category_report):
    """Create an API client with an isolated analytics service."""

    class StubAnalyticsService:
        def get_identity_categories(self):
            return category_report

        def get_category_distribution(self):
            return category_report["categories"]

    app = create_app()

    app.dependency_overrides[get_analytics_service] = (
        lambda: StubAnalyticsService()
    )

    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()


def test_identity_categories_returns_200(client):
    """The complete report endpoint must return HTTP 200."""

    response = client.get(REPORT_PATH)

    assert response.status_code == 200


def test_identity_categories_preserves_report(
    client,
    category_report,
):
    """The HTTP response must preserve the original report."""

    response = client.get(REPORT_PATH)

    assert response.json() == category_report


def test_category_distribution_returns_200(client):
    """The distribution endpoint must return HTTP 200."""

    response = client.get(DISTRIBUTION_PATH)

    assert response.status_code == 200


def test_category_distribution_preserves_data(
    client,
    category_report,
):
    """The distribution response must preserve service data."""

    response = client.get(DISTRIBUTION_PATH)

    assert response.json() == category_report["categories"]


def test_category_without_techniques_is_preserved(client):
    """Zero-count categories must remain in the API response."""

    response = client.get(DISTRIBUTION_PATH)

    assert response.status_code == 200

    empty_categories = [
        item
        for item in response.json()
        if item["technique_count"] == 0
    ]

    assert empty_categories == [
        {
            "category_id": "IDENTITY_DISCOVERY",
            "category_name": "Identity Discovery",
            "technique_count": 0,
            "actor_count": 0,
        }
    ]


@pytest.mark.parametrize(
    "path",
    [REPORT_PATH, DISTRIBUTION_PATH],
)
def test_category_endpoints_reject_post(client, path):
    """Category endpoints must reject POST requests."""

    response = client.post(path)

    assert response.status_code == 405


@pytest.mark.parametrize(
    "path",
    [REPORT_PATH, DISTRIBUTION_PATH],
)
def test_category_endpoints_return_503_when_source_missing(path):
    """Unavailable data sources must produce HTTP 503."""

    class UnavailableAnalyticsService:
        def get_identity_categories(self):
            raise FileNotFoundError(
                "/internal/private/identity_attack_categories.csv"
            )

        def get_category_distribution(self):
            raise FileNotFoundError(
                "/internal/private/identity_cti.db"
            )

    app = create_app()

    app.dependency_overrides[get_analytics_service] = (
        lambda: UnavailableAnalyticsService()
    )

    try:
        with TestClient(app) as test_client:
            response = test_client.get(path)
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 503

    assert response.json() == {
        "detail": "Analytics data source unavailable"
    }

    assert "/internal/private/" not in response.text


@pytest.mark.parametrize(
    ("path", "expected_schema", "is_list"),
    [
        (
            REPORT_PATH,
            "IdentityCategoriesResponse",
            False,
        ),
        (
            DISTRIBUTION_PATH,
            "CategoryDistributionItem",
            True,
        ),
    ],
)
def test_category_endpoints_openapi_contract(
    client,
    path,
    expected_schema,
    is_list,
):
    """OpenAPI must document the correct response models."""

    response = client.get("/openapi.json")

    assert response.status_code == 200

    operation = response.json()["paths"][path]["get"]

    assert {"200", "503"} <= set(
        operation["responses"]
    )

    response_schema = operation["responses"]["200"][
        "content"
    ]["application/json"]["schema"]

    expected_ref = (
        f"#/components/schemas/{expected_schema}"
    )

    if is_list:
        assert response_schema["type"] == "array"
        assert response_schema["items"]["$ref"] == expected_ref
    else:
        assert response_schema["$ref"] == expected_ref


def test_report_and_distribution_are_consistent(client):
    """The two category endpoints must return consistent data."""

    report_response = client.get(REPORT_PATH)
    distribution_response = client.get(DISTRIBUTION_PATH)

    assert report_response.status_code == 200
    assert distribution_response.status_code == 200

    assert (
        report_response.json()["categories"]
        == distribution_response.json()
    )
