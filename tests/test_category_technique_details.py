
"""Tests for detailed identity category technique mappings."""

import sqlite3
from contextlib import closing, contextmanager

import pytest

from identity_threat_intelligence.analytics import (
    identity_categories,
)
from pydantic import ValidationError

from identity_threat_intelligence.analytics.service import (
    AnalyticsService,
)
from identity_threat_intelligence.api.schemas.analytics import (
    CategoryTechniquesResponse,
)


@pytest.fixture
def category_data(monkeypatch, tmp_path):
    """Provide isolated taxonomy, mappings, and SQLite catalog."""

    categories = {
        "ACCOUNT_ABUSE": {
            "category_id": "ACCOUNT_ABUSE",
            "category_name": "Account Abuse",
        },
        "IDENTITY_DISCOVERY": {
            "category_id": "IDENTITY_DISCOVERY",
            "category_name": "Identity Discovery",
        },
    }

    mappings = [
        {
            "technique_id": "T1078",
            "category_id": "ACCOUNT_ABUSE",
            "rationale": "Abuse of legitimate accounts.",
        },
        {
            "technique_id": "T1078.001",
            "category_id": "ACCOUNT_ABUSE",
            "rationale": "Abuse of default accounts.",
        },
    ]

    database = tmp_path / "test_categories.db"


    with closing(sqlite3.connect(database)) as connection:
        with connection:
            connection.execute(
                """
                CREATE TABLE techniques (
                    attack_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL
                )
                """
            )

            connection.executemany(
                """
                INSERT INTO techniques (attack_id, name)
                VALUES (?, ?)
                """,
                [
                    ("T1078", "Valid Accounts"),
                    ("T1078.001", "Default Accounts"),
                ],
            )

    @contextmanager
    def readonly_connection():
        connection = sqlite3.connect(
            f"file:{database}?mode=ro",
            uri=True,
        )
        connection.row_factory = sqlite3.Row

        try:
            yield connection
        finally:
            connection.close()

    monkeypatch.setattr(
        identity_categories,
        "load_categories",
        lambda: categories,
    )

    monkeypatch.setattr(
        identity_categories,
        "load_technique_categories",
        lambda: mappings,
    )

    monkeypatch.setattr(
        identity_categories,
        "open_readonly_connection",
        readonly_connection,
    )

    return mappings


def test_get_category_techniques(category_data):
    result = identity_categories.get_category_techniques(
        "ACCOUNT_ABUSE"
    )

    assert result["category_id"] == "ACCOUNT_ABUSE"
    assert result["category_name"] == "Account Abuse"
    assert result["technique_count"] == 2

    assert result["techniques"] == [
        {
            "technique_id": "T1078",
            "technique_name": "Valid Accounts",
            "rationale": "Abuse of legitimate accounts.",
        },
        {
            "technique_id": "T1078.001",
            "technique_name": "Default Accounts",
            "rationale": "Abuse of default accounts.",
        },
    ]


def test_empty_category_returns_empty_list(category_data):
    result = identity_categories.get_category_techniques(
        "IDENTITY_DISCOVERY"
    )

    assert result["technique_count"] == 0
    assert result["techniques"] == []


def test_unknown_category_is_rejected(category_data):
    with pytest.raises(
        ValueError,
        match="Unknown identity category",
    ):
        identity_categories.get_category_techniques(
            "UNKNOWN_CATEGORY"
        )


def test_missing_technique_is_rejected(category_data):
    category_data.append(
        {
            "technique_id": "T9999",
            "category_id": "ACCOUNT_ABUSE",
            "rationale": "Test missing technique.",
        }
    )

    with pytest.raises(
        ValueError,
        match="Category mappings reference unknown techniques",
    ):
        identity_categories.get_category_techniques(
            "ACCOUNT_ABUSE"
        )


def test_category_techniques_are_sorted(category_data):
    category_data.reverse()

    result = identity_categories.get_category_techniques(
        "ACCOUNT_ABUSE"
    )

    assert [
        technique["technique_id"]
        for technique in result["techniques"]
    ] == ["T1078", "T1078.001"]


def test_service_get_category_techniques(monkeypatch):
    """The service delegates category lookups to the analytics engine."""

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

    def fake_get_category_techniques(category_id):
        assert category_id == "ACCOUNT_ABUSE"
        return expected

    monkeypatch.setattr(
        identity_categories,
        "get_category_techniques",
        fake_get_category_techniques,
    )

    service = AnalyticsService()

    result = service.get_category_techniques("ACCOUNT_ABUSE")

    assert result == expected


def test_service_rejects_empty_category_id():
    """The service rejects an empty category identifier."""

    service = AnalyticsService()

    with pytest.raises(
        ValueError,
        match="ATT&CK identifier must be a non-empty string",
    ):
        service.get_category_techniques("")


def test_category_techniques_response_schema():
    """The Pydantic response accepts valid category details."""

    payload = {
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

    result = CategoryTechniquesResponse.model_validate(payload)

    assert result.category_id == "ACCOUNT_ABUSE"
    assert result.technique_count == 1
    assert result.techniques[0].technique_name == "Valid Accounts"


def test_category_techniques_schema_rejects_extra_fields():
    """The response schema rejects unexpected technique fields."""

    payload = {
        "category_id": "ACCOUNT_ABUSE",
        "category_name": "Account Abuse",
        "technique_count": 1,
        "techniques": [
            {
                "technique_id": "T1078",
                "technique_name": "Valid Accounts",
                "rationale": "Abuse of legitimate accounts.",
                "unexpected_field": "invalid",
            }
        ],
    }

    with pytest.raises(ValidationError):
        CategoryTechniquesResponse.model_validate(payload)
