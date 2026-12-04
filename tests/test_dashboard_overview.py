
"""Tests for Intelligence Overview KPI preparation."""

import pytest

from identity_threat_intelligence.dashboard.views.overview import (
    build_kpi_items,
    format_kpi_value,
)


@pytest.fixture
def metrics():
    return {
        "total_techniques": 29,
        "total_threat_actors": 89,
        "total_relationships": 224,
        "technique_coverage_percent": 93.1,
        "actor_coverage_percent": 100.0,
        "average_techniques_per_actor": 2.52,
    }


@pytest.mark.parametrize(
    ("value", "kind", "expected"),
    [
        (29, "integer", "29"),
        (1200, "integer", "1,200"),
        (93.1, "percent", "93.1%"),
        (100.0, "percent", "100.0%"),
        (2.52, "decimal", "2.52"),
    ],
)
def test_format_kpi_value(value, kind, expected):
    assert format_kpi_value(value, kind) == expected


def test_build_kpi_items(metrics):
    items = build_kpi_items(metrics)

    assert len(items) == 6
    assert items[0] == ("Identity Techniques", "29")
    assert items[1] == ("Threat Actors", "89")
    assert items[2] == ("ATT&CK Relationships", "224")
    assert items[3] == ("Technique Coverage", "93.1%")
    assert items[4] == ("Actor Coverage", "100.0%")
    assert items[5] == ("Avg. Techniques / Actor", "2.52")


def test_missing_kpi_field(metrics):
    del metrics["total_techniques"]

    with pytest.raises(ValueError, match="Missing KPI field"):
        build_kpi_items(metrics)


@pytest.mark.parametrize(
    "invalid_value",
    [None, "29", True, [], {}],
)
def test_invalid_kpi_value(invalid_value):
    with pytest.raises(ValueError, match="Invalid KPI value"):
        format_kpi_value(invalid_value, "integer")


def test_unsupported_kpi_format():
    with pytest.raises(ValueError, match="Unsupported KPI format"):
        format_kpi_value(29, "unsupported")


from identity_threat_intelligence.dashboard.views.overview import (
    build_ranking_chart_data,
)


def test_build_technique_ranking_data():
    items = [
        {
            "attack_id": "T1078",
            "name": "Valid Accounts",
            "actor_count": 47,
        }
    ]

    result = build_ranking_chart_data(
        items,
        count_field="actor_count",
    )

    assert result == [
        {
            "label": "T1078 — Valid Accounts",
            "count": 47,
        }
    ]


def test_build_actor_ranking_data():
    items = [
        {
            "attack_id": "G0016",
            "name": "APT29",
            "technique_count": 11,
        }
    ]

    result = build_ranking_chart_data(
        items,
        count_field="technique_count",
    )

    assert result == [
        {
            "label": "G0016 — APT29",
            "count": 11,
        }
    ]


def test_ranking_preserves_backend_order():
    items = [
        {
            "attack_id": "T1078",
            "name": "Valid Accounts",
            "actor_count": 47,
        },
        {
            "attack_id": "T1110",
            "name": "Brute Force",
            "actor_count": 20,
        },
    ]

    result = build_ranking_chart_data(
        items,
        count_field="actor_count",
    )

    assert [item["count"] for item in result] == [47, 20]


def test_empty_ranking():
    assert build_ranking_chart_data(
        [],
        count_field="actor_count",
    ) == []


def test_unsupported_ranking_metric():
    with pytest.raises(
        ValueError,
        match="Unsupported ranking metric",
    ):
        build_ranking_chart_data(
            [],
            count_field="invalid",
        )


@pytest.mark.parametrize(
    "invalid_item",
    [
        {"name": "Valid Accounts", "actor_count": 47},
        {"attack_id": "T1078", "actor_count": 47},
        {
            "attack_id": "T1078",
            "name": "Valid Accounts",
            "actor_count": "47",
        },
        {
            "attack_id": "T1078",
            "name": "Valid Accounts",
            "actor_count": True,
        },
        {
            "attack_id": "T1078",
            "name": "Valid Accounts",
            "actor_count": -1,
        },
        None,
    ],
)
def test_invalid_ranking_item(invalid_item):
    with pytest.raises(
        ValueError,
        match="Invalid ranking item",
    ):
        build_ranking_chart_data(
            [invalid_item],
            count_field="actor_count",
        )


def test_invalid_ranking_collection():
    with pytest.raises(
        ValueError,
        match="Invalid ranking data",
    ):
        build_ranking_chart_data(
            None,
            count_field="actor_count",
        )


from identity_threat_intelligence.dashboard.views.overview import (
    build_category_chart_data,
)


@pytest.fixture
def categories():
    return [
        {
            "category_id": "ACCOUNT_ABUSE",
            "category_name": "Account Abuse",
            "technique_count": 9,
            "actor_count": 67,
        },
        {
            "category_id": "CRED_ATTACK",
            "category_name": "Credential Attacks",
            "technique_count": 5,
            "actor_count": 30,
        },
    ]


def test_category_technique_counts(categories):
    result = build_category_chart_data(
        categories,
        metric="technique_count",
    )

    assert result == [
        {"label": "Account Abuse", "count": 9},
        {"label": "Credential Attacks", "count": 5},
    ]


def test_category_actor_counts(categories):
    result = build_category_chart_data(
        categories,
        metric="actor_count",
    )

    assert result == [
        {"label": "Account Abuse", "count": 67},
        {"label": "Credential Attacks", "count": 30},
    ]


def test_category_order_is_preserved(categories):
    result = build_category_chart_data(
        categories,
        metric="technique_count",
    )

    assert [item["label"] for item in result] == [
        "Account Abuse",
        "Credential Attacks",
    ]


def test_empty_category_collection():
    assert build_category_chart_data(
        [],
        metric="actor_count",
    ) == []


def test_unsupported_category_metric(categories):
    with pytest.raises(
        ValueError,
        match="Unsupported category metric",
    ):
        build_category_chart_data(
            categories,
            metric="unsupported",
        )


def test_invalid_category_collection():
    with pytest.raises(
        ValueError,
        match="Invalid category data",
    ):
        build_category_chart_data(
            None,
            metric="technique_count",
        )


@pytest.mark.parametrize(
    "invalid_category",
    [
        None,
        {},
        {
            "category_id": "ACCOUNT_ABUSE",
            "technique_count": 9,
        },
        {
            "category_id": "ACCOUNT_ABUSE",
            "category_name": "Account Abuse",
            "technique_count": "9",
        },
        {
            "category_id": "ACCOUNT_ABUSE",
            "category_name": "Account Abuse",
            "technique_count": True,
        },
        {
            "category_id": "ACCOUNT_ABUSE",
            "category_name": "Account Abuse",
            "technique_count": -1,
        },
    ],
)
def test_invalid_category_item(invalid_category):
    with pytest.raises(
        ValueError,
        match="Invalid category item",
    ):
        build_category_chart_data(
            [invalid_category],
            metric="technique_count",
        )


from identity_threat_intelligence.dashboard.views.overview import (
    build_analytical_context,
)


@pytest.fixture
def analytical_overview():
    return {
        "data_source": "MITRE ATT&CK Enterprise",
        "methodology": {
            "technique_ranking": (
                "Number of distinct ATT&CK groups."
            ),
            "actor_ranking": (
                "Number of distinct identity techniques."
            ),
        },
        "limitations": [
            "Rankings reflect ATT&CK documentation coverage.",
            "Rankings do not measure attack frequency.",
        ],
    }


def test_build_analytical_context(analytical_overview):
    result = build_analytical_context(analytical_overview)

    assert result["data_source"] == "MITRE ATT&CK Enterprise"
    assert result["technique_ranking"] == (
        "Number of distinct ATT&CK groups."
    )
    assert result["actor_ranking"] == (
        "Number of distinct identity techniques."
    )
    assert len(result["limitations"]) == 2


def test_empty_limitations_are_accepted(analytical_overview):
    analytical_overview["limitations"] = []

    result = build_analytical_context(analytical_overview)

    assert result["limitations"] == []


@pytest.mark.parametrize(
    "change",
    [
        {"data_source": None},
        {"data_source": "   "},
        {"methodology": None},
        {"methodology": []},
        {"methodology": {"actor_ranking": "Valid"}},
        {
            "methodology": {
                "technique_ranking": "Valid",
                "actor_ranking": "",
            }
        },
        {"limitations": None},
        {"limitations": ["Valid", ""]},
        {"limitations": ["Valid", 42]},
    ],
)
def test_invalid_analytical_context(
    analytical_overview,
    change,
):
    analytical_overview.update(change)

    with pytest.raises(
        ValueError,
        match="Invalid analytical context",
    ):
        build_analytical_context(analytical_overview)
