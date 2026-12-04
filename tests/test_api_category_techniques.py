
"""HTTP tests for identity category technique mappings."""

import pytest
from fastapi.testclient import TestClient

from identity_threat_intelligence.api.main import create_app
from identity_threat_intelligence.analytics.service import (
    AnalyticsService,
)
from identity_threat_intelligence.analytics.identity_categories import (
    UnknownIdentityCategoryError,
)


ENDPOINT = "/api/v1/analytics/identity-categories"


@pytest.fixture
def client():
    """Create an isolated FastAPI test client."""

    with TestClient(create_app()) as test_client:
        yield test_client


def test_category_techniques_http_200(client, monkeypatch):
    """A known category returns the expected technique mappings."""

    expected = {
        "category_id": "ACCOUNT_ABUSE",
        "category_name": "Account Abuse",
        "technique_count": 1,
        "techniques": [
            {
                "technique_id": "T1078",
                "technique_name": "Valid Accounts",
                "rationale": "Abuse of legitimate accounts.",
            }
        ],
    }

    def fake_lookup(self, category_id):
        assert category_id == "ACCOUNT_ABUSE"
        return expected

    monkeypatch.setattr(
        AnalyticsService,
        "get_category_techniques",
        fake_lookup,
    )

    response = client.get(
        f"{ENDPOINT}/ACCOUNT_ABUSE/techniques"
    )

    assert response.status_code == 200
    assert response.json() == expected


def test_empty_category_http_200(client, monkeypatch):
    """An existing category without mappings returns HTTP 200."""

    expected = {
        "category_id": "IDENTITY_DISCOVERY",
        "category_name": "Identity Discovery",
        "technique_count": 0,
        "techniques": [],
    }

    monkeypatch.setattr(
        AnalyticsService,
        "get_category_techniques",
        lambda self, category_id: expected,
    )

    response = client.get(
        f"{ENDPOINT}/IDENTITY_DISCOVERY/techniques"
    )

    assert response.status_code == 200
    assert response.json()["techniques"] == []


def test_unknown_category_http_404(client, monkeypatch):
    """Unknown categories produce HTTP 404."""

    def fake_lookup(self, category_id):
        raise UnknownIdentityCategoryError(
            f"Unknown identity category: {category_id}"
        )

    monkeypatch.setattr(
        AnalyticsService,
        "get_category_techniques",
        fake_lookup,
    )

    response = client.get(
        f"{ENDPOINT}/UNKNOWN_CATEGORY/techniques"
    )

    assert response.status_code == 404
    assert response.json() == {
        "detail": "Identity category not found."
    }


def test_invalid_category_id_http_422(client):
    """Malformed category identifiers are rejected."""

    response = client.get(
        f"{ENDPOINT}/invalid-category/techniques"
    )

    assert response.status_code == 422


def test_missing_data_source_http_503(client, monkeypatch):
    """Unavailable source files produce HTTP 503."""

    def fake_lookup(self, category_id):
        raise FileNotFoundError("Reference file unavailable.")

    monkeypatch.setattr(
        AnalyticsService,
        "get_category_techniques",
        fake_lookup,
    )

    response = client.get(
        f"{ENDPOINT}/ACCOUNT_ABUSE/techniques"
    )

    assert response.status_code == 503
