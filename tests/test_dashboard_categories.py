
"""Tests for Identity Attack Categories dashboard data."""

import copy

import pytest

from identity_threat_intelligence.dashboard.views.categories import (
    build_category_summary,
    build_category_detail,
    build_category_technique_details,
    build_category_methodology,
)


@pytest.fixture
def category_report():
    return {
        "analysis": "Identity Attack Categories",
        "taxonomy": "Project-defined identity threat taxonomy",
        "coverage": {
            "total_techniques": 29,
            "classified_techniques": 29,
            "total_mappings": 35,
            "missing_techniques": [],
            "unknown_techniques": [],
            "valid": True,
        },
        "categories": [
            {
                "category_id": "ACCOUNT_ABUSE",
                "category_name": "Account Abuse",
                "technique_count": 35,
                "actor_count": 67,
            },
            {
                "category_id": "IDENTITY_DISCOVERY",
                "category_name": "Identity Discovery",
                "technique_count": 0,
                "actor_count": 0,
            },
        ],
    }


def test_build_category_summary(category_report):
    result = build_category_summary(category_report)

    assert result["total_categories"] == 2
    assert result["total_techniques"] == 29
    assert result["classified_techniques"] == 29
    assert result["total_mappings"] == 35
    assert result["categories_without_techniques"] == 1
    assert result["coverage_valid"] is True


def test_empty_category_is_preserved(category_report):
    result = build_category_summary(category_report)

    assert result["categories_without_techniques"] == 1


def test_invalid_report():
    with pytest.raises(
        ValueError,
        match="Invalid identity categories report",
    ):
        build_category_summary(None)  # type: ignore


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [
        ("total_techniques", -1),
        ("classified_techniques", True),
        ("total_mappings", "35"),
        ("missing_techniques", None),
        ("unknown_techniques", "T1078"),
        ("valid", "True"),
    ],
)
def test_invalid_coverage_fields(
    category_report,
    field,
    invalid_value,
):
    category_report["coverage"][field] = invalid_value

    with pytest.raises(ValueError):
        build_category_summary(category_report)


def test_rejects_inconsistent_coverage(category_report):
    category_report["coverage"]["classified_techniques"] = 30

    with pytest.raises(
        ValueError,
        match="Inconsistent category coverage data",
    ):
        build_category_summary(category_report)


def test_rejects_inconsistent_mappings(category_report):
    category_report["coverage"]["total_mappings"] = 34

    with pytest.raises(
        ValueError,
        match="Inconsistent category mapping count",
    ):
        build_category_summary(category_report)


def test_rejects_duplicate_categories(category_report):
    category_report["categories"].append(
        copy.deepcopy(category_report["categories"][0])
    )

    with pytest.raises(
        ValueError,
        match="Duplicate identity category",
    ):
        build_category_summary(category_report)


def test_rejects_invalid_category_count(category_report):
    category_report["categories"][0]["actor_count"] = -1

    with pytest.raises(
        ValueError,
        match="Invalid category distribution data",
    ):
        build_category_summary(category_report)


@pytest.mark.parametrize(
    ("category_id", "expected_techniques", "expected_actors"),
    [
        ("ACCOUNT_ABUSE", 35, 67),
        ("IDENTITY_DISCOVERY", 0, 0),
    ],
)
def test_build_category_detail(
    category_report,
    category_id,
    expected_techniques,
    expected_actors,
):
    result = build_category_detail(
        category_report,
        category_id,
    )

    assert result["category_id"] == category_id
    assert result["technique_count"] == expected_techniques
    assert result["actor_count"] == expected_actors


@pytest.mark.parametrize(
    "invalid_id",
    ["", "   ", None],
)
def test_category_detail_rejects_invalid_id(
    category_report,
    invalid_id,
):
    with pytest.raises(
        ValueError,
        match="Invalid identity category ID",
    ):
        build_category_detail(category_report, invalid_id)


def test_category_detail_rejects_unknown_category(
    category_report,
):
    with pytest.raises(
        ValueError,
        match="Identity category not found",
    ):
        build_category_detail(
            category_report,
            "UNKNOWN_CATEGORY",
        )


def test_category_detail_rejects_invalid_report(
    category_report,
):
    category_report["coverage"]["total_mappings"] = 99

    with pytest.raises(
        ValueError,
        match="Inconsistent category mapping count",
    ):
        build_category_detail(
            category_report,
            "ACCOUNT_ABUSE",
        )


@pytest.fixture
def category_technique_response():
    return {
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


def test_build_category_technique_details(
    category_technique_response,
):
    result = build_category_technique_details(
        category_technique_response,
        "ACCOUNT_ABUSE",
    )

    assert result["category_id"] == "ACCOUNT_ABUSE"
    assert result["technique_count"] == 1
    assert result["rows"] == [
        {
            "ATT&CK ID": "T1078",
            "Technique": "Valid Accounts",
            "Rationale": "Abuse of legitimate accounts.",
        }
    ]


def test_empty_category_technique_details(
    category_technique_response,
):
    category_technique_response.update(
        {
            "category_id": "IDENTITY_DISCOVERY",
            "category_name": "Identity Discovery",
            "technique_count": 0,
            "techniques": [],
        }
    )

    result = build_category_technique_details(
        category_technique_response,
        "IDENTITY_DISCOVERY",
    )

    assert result["technique_count"] == 0
    assert result["rows"] == []


def test_invalid_category_technique_response():
    with pytest.raises(
        ValueError,
        match="Invalid category technique details",
    ):
        build_category_technique_details(
            None, # type: ignore
            "ACCOUNT_ABUSE",
        )


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [
        ("category_id", ""),
        ("category_name", ""),
        ("technique_count", True),
        ("techniques", None),
    ],
)
def test_invalid_category_technique_fields(
    category_technique_response,
    field,
    invalid_value,
):
    category_technique_response[field] = invalid_value

    with pytest.raises(
        ValueError,
        match="Invalid category technique details",
    ):
        build_category_technique_details(
            category_technique_response,
            "ACCOUNT_ABUSE",
        )


def test_rejects_unexpected_category(
    category_technique_response,
):
    with pytest.raises(
        ValueError,
        match="Unexpected category technique response",
    ):
        build_category_technique_details(
            category_technique_response,
            "CRED_THEFT",
        )


def test_rejects_inconsistent_category_technique_count(
    category_technique_response,
):
    category_technique_response["technique_count"] = 2

    with pytest.raises(
        ValueError,
        match="Inconsistent category technique count",
    ):
        build_category_technique_details(
            category_technique_response,
            "ACCOUNT_ABUSE",
        )


def test_rejects_duplicate_category_techniques(
    category_technique_response,
):
    category_technique_response["techniques"] *= 2
    category_technique_response["technique_count"] = 2

    with pytest.raises(
        ValueError,
        match="Duplicate category technique",
    ):
        build_category_technique_details(
            category_technique_response,
            "ACCOUNT_ABUSE",
        )


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [
        ("technique_id", "INVALID"),
        ("technique_name", ""),
        ("rationale", ""),
    ],
)
def test_invalid_category_technique_item(
    category_technique_response,
    field,
    invalid_value,
):
    category_technique_response["techniques"][0][field] = invalid_value

    with pytest.raises(
        ValueError,
        match="Invalid category technique item",
    ):
        build_category_technique_details(
            category_technique_response,
            "ACCOUNT_ABUSE",
        )


def test_build_category_methodology(category_report):
    category_report["limitations"] = [
        "Categories are project-defined.",
        "Techniques may belong to multiple categories.",
    ]

    result = build_category_methodology(category_report)

    assert result["taxonomy"] == (
        "Project-defined identity threat taxonomy"
    )
    assert result["total_techniques"] == 29
    assert result["classified_techniques"] == 29
    assert result["total_mappings"] == 35
    assert result["coverage_valid"] is True
    assert len(result["limitations"]) == 2


def test_category_methodology_rejects_missing_limitations(
    category_report,
):
    with pytest.raises(
        ValueError,
        match="Invalid category methodology report",
    ):
        build_category_methodology(category_report)


def test_category_methodology_rejects_empty_limitations(
    category_report,
):
    category_report["limitations"] = []

    with pytest.raises(
        ValueError,
        match="Invalid category methodology report",
    ):
        build_category_methodology(category_report)


def test_category_methodology_rejects_blank_limitation(
    category_report,
):
    category_report["limitations"] = ["Valid limitation", "  "]

    with pytest.raises(
        ValueError,
        match="Invalid category methodology report",
    ):
        build_category_methodology(category_report)


def test_category_methodology_rejects_invalid_taxonomy(
    category_report,
):
    category_report["limitations"] = ["Valid limitation"]
    category_report["taxonomy"] = ""

    with pytest.raises(
        ValueError,
        match="Invalid category methodology report",
    ):
        build_category_methodology(category_report)


def test_category_methodology_rejects_invalid_analysis(
    category_report,
):
    category_report["limitations"] = ["Valid limitation"]
    category_report["analysis"] = None

    with pytest.raises(
        ValueError,
        match="Invalid category methodology report",
    ):
        build_category_methodology(category_report)


def test_category_methodology_rejects_invalid_coverage(
    category_report,
):
    category_report["limitations"] = ["Valid limitation"]
    category_report["coverage"]["total_mappings"] = 99

    with pytest.raises(
        ValueError,
        match="Inconsistent category mapping count",
    ):
        build_category_methodology(category_report)
