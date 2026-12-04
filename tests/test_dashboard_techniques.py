
"""Tests for Technique Correlation dashboard data preparation."""

import pytest

from identity_threat_intelligence.dashboard.views.techniques import (
    build_technique_cooccurrence,
    normalize_technique_id,
    build_top_cooccurrences,
    build_technique_actors,
)


@pytest.fixture
def cooccurrence_response():
    return {
        "technique_a": "T1078",
        "technique_b": "T1110",
        "actors_technique_a": 47,
        "actors_technique_b": 16,
        "shared_actor_count": 9,
        "shared_actors": [
            "G0007",
            "G0035",
            "G0049",
            "G0053",
            "G0087",
            "G0096",
            "G0117",
            "G1055",
            "G1057",
        ],
        "support": 0.1011,
        "jaccard_similarity": 0.1667,
    }


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("T1078", "T1078"),
        ("t1078", "T1078"),
        (" t1555.003 ", "T1555.003"),
    ],
)
def test_normalize_technique_id(value, expected):
    assert normalize_technique_id(value) == expected


@pytest.mark.parametrize(
    "invalid_id",
    [
        "",
        "T107",
        "T10780",
        "G0016",
        "T1078.00",
        "T1078.0000",
        None,
    ],
)
def test_invalid_technique_id(invalid_id):
    with pytest.raises(
        ValueError,
        match="Invalid ATT&CK technique identifier",
    ):
        normalize_technique_id(invalid_id)


def test_build_technique_cooccurrence(cooccurrence_response):
    result = build_technique_cooccurrence(
        cooccurrence_response
    )

    assert result["technique_a"] == "T1078"
    assert result["technique_b"] == "T1110"
    assert result["shared_actor_count"] == 9
    assert result["union_actor_count"] == 54
    assert len(result["shared_actors"]) == 9
    assert result["support"] == 0.1011
    assert result["jaccard_similarity"] == 0.1667


def test_cooccurrence_with_no_associations(
    cooccurrence_response,
):
    cooccurrence_response.update(
        {
            "actors_technique_a": 0,
            "actors_technique_b": 0,
            "shared_actor_count": 0,
            "shared_actors": [],
            "support": 0.0,
            "jaccard_similarity": 0.0,
        }
    )

    result = build_technique_cooccurrence(
        cooccurrence_response
    )

    assert result["union_actor_count"] == 0
    assert result["shared_actors"] == []


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [
        ("technique_a", "INVALID"),
        ("technique_b", None),
        ("actors_technique_a", -1),
        ("actors_technique_b", True),
        ("shared_actor_count", -1),
        ("shared_actors", "G0007"),
        ("support", 1.1),
        ("support", float("nan")),
        ("jaccard_similarity", -0.1),
        ("jaccard_similarity", "0.5"),
    ],
)
def test_invalid_cooccurrence_fields(
    cooccurrence_response,
    field,
    invalid_value,
):
    cooccurrence_response[field] = invalid_value

    with pytest.raises(
        ValueError,
        match="Invalid technique co-occurrence data",
    ):
        build_technique_cooccurrence(cooccurrence_response)


def test_rejects_incorrect_shared_count(
    cooccurrence_response,
):
    cooccurrence_response["shared_actor_count"] = 8

    with pytest.raises(
        ValueError,
        match="Inconsistent technique co-occurrence data",
    ):
        build_technique_cooccurrence(cooccurrence_response)


def test_rejects_inconsistent_jaccard(
    cooccurrence_response,
):
    cooccurrence_response["jaccard_similarity"] = 0.5

    with pytest.raises(
        ValueError,
        match="Inconsistent technique co-occurrence data",
    ):
        build_technique_cooccurrence(cooccurrence_response)


def test_rejects_duplicate_shared_actors(
    cooccurrence_response,
):
    cooccurrence_response["shared_actors"][1] = "G0007"

    with pytest.raises(
        ValueError,
        match="Inconsistent technique co-occurrence data",
    ):
        build_technique_cooccurrence(cooccurrence_response)


def test_rejects_nonzero_support_without_shared_actors(
    cooccurrence_response,
):
    cooccurrence_response.update(
        {
            "actors_technique_a": 2,
            "actors_technique_b": 3,
            "shared_actor_count": 0,
            "shared_actors": [],
            "support": 0.1,
            "jaccard_similarity": 0.0,
        }
    )

    with pytest.raises(
        ValueError,
        match="Inconsistent technique co-occurrence data",
    ):
        build_technique_cooccurrence(cooccurrence_response)


@pytest.fixture
def top_cooccurrence_pair():
    return {
        "technique_a": "T1078",
        "technique_b": "T1110",
        "hierarchy": "different_families",
        "shared_actor_count": 9,
        "shared_actors": [
            "G0007",
            "G0035",
            "G0049",
            "G0053",
            "G0087",
            "G0096",
            "G0117",
            "G1055",
            "G1057",
        ],
        "support": 0.1011,
        "jaccard_similarity": 0.1667,
    }


def test_build_top_cooccurrences(top_cooccurrence_pair):
    result = build_top_cooccurrences(
        [top_cooccurrence_pair]
    )

    assert len(result) == 1
    assert result[0]["Technique A"] == "T1078"
    assert result[0]["Technique B"] == "T1110"
    assert result[0]["Hierarchy"] == "Different Families"
    assert result[0]["Shared Actors"] == 9
    assert result[0]["Support (%)"] == 10.11
    assert result[0]["Jaccard (%)"] == 16.67


def test_empty_top_cooccurrences():
    assert build_top_cooccurrences([]) == []


def test_top_cooccurrences_preserve_order(
    top_cooccurrence_pair,
):
    second_pair = {
        "technique_a": "T1078",
        "technique_b": "T1078.002",
        "hierarchy": "parent_child",
        "shared_actor_count": 11,
        "shared_actors": [
            "G0034",
            "G0049",
            "G0102",
            "G0114",
            "G0119",
            "G1017",
            "G1021",
            "G1040",
            "G1043",
            "G1055",
            "G1057",
        ],
        "support": 0.1236,
        "jaccard_similarity": 0.1964,
    }

    result = build_top_cooccurrences(
        [top_cooccurrence_pair, second_pair]
    )

    assert result[0]["Technique B"] == "T1110"
    assert result[1]["Technique B"] == "T1078.002"


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [
        ("technique_a", "INVALID"),
        ("technique_b", None),
        ("hierarchy", ""),
        ("shared_actor_count", True),
        ("shared_actors", "G0007"),
        ("support", float("nan")),
        ("jaccard_similarity", 1.5),
        ("support", True),
    ],
)
def test_invalid_top_cooccurrence_fields(
    top_cooccurrence_pair,
    field,
    invalid_value,
):
    top_cooccurrence_pair[field] = invalid_value

    with pytest.raises(
        ValueError,
        match="Invalid co-occurrence pair",
    ):
        build_top_cooccurrences([top_cooccurrence_pair])


def test_top_cooccurrence_rejects_incorrect_count(
    top_cooccurrence_pair,
):
    top_cooccurrence_pair["shared_actor_count"] = 8

    with pytest.raises(
        ValueError,
        match="Inconsistent co-occurrence pair",
    ):
        build_top_cooccurrences([top_cooccurrence_pair])


def test_top_cooccurrence_rejects_duplicate_actors(
    top_cooccurrence_pair,
):
    top_cooccurrence_pair["shared_actors"][1] = "G0007"

    with pytest.raises(
        ValueError,
        match="Inconsistent co-occurrence pair",
    ):
        build_top_cooccurrences([top_cooccurrence_pair])


def test_top_cooccurrence_rejects_invalid_actor(
    top_cooccurrence_pair,
):
    top_cooccurrence_pair["shared_actors"][0] = "INVALID"

    with pytest.raises(
        ValueError,
        match="Inconsistent co-occurrence pair",
    ):
        build_top_cooccurrences([top_cooccurrence_pair])


def test_invalid_top_cooccurrences_collection():
    with pytest.raises(
        ValueError,
        match="Invalid top co-occurrences data",
    ):
        build_top_cooccurrences(None) # type: ignore


def test_build_technique_actors():
    actors = [
        {"actor_id": "G0026", "actor_name": "APT18"},
        {"actor_id": "G0016", "actor_name": "APT29"},
    ]

    result = build_technique_actors(actors)

    assert result == [
        {
            "ATT&CK Group ID": "G0026",
            "Threat Actor": "APT18",
        },
        {
            "ATT&CK Group ID": "G0016",
            "Threat Actor": "APT29",
        },
    ]


def test_empty_technique_actors():
    assert build_technique_actors([]) == []


def test_invalid_technique_actors_collection():
    with pytest.raises(
        ValueError,
        match="Invalid technique actors data",
    ):
        build_technique_actors(None) # type: ignore


@pytest.mark.parametrize(
    "invalid_actor",
    [
        None,
        {},
        {"actor_id": "INVALID", "actor_name": "APT18"},
        {"actor_id": "G0026", "actor_name": ""},
        {"actor_id": "G0026", "actor_name": None},
    ],
)
def test_invalid_technique_actor_item(invalid_actor):
    with pytest.raises(
        ValueError,
        match="Invalid technique actor item",
    ):
        build_technique_actors([invalid_actor])


def test_duplicate_technique_actors():
    actors = [
        {"actor_id": "G0026", "actor_name": "APT18"},
        {"actor_id": "G0026", "actor_name": "APT18"},
    ]

    with pytest.raises(
        ValueError,
        match="Duplicate technique actor",
    ):
        build_technique_actors(actors)


def test_technique_actor_order_is_preserved():
    actors = [
        {"actor_id": "G0035", "actor_name": "Actor B"},
        {"actor_id": "G0026", "actor_name": "Actor A"},
    ]

    result = build_technique_actors(actors)

    assert [item["ATT&CK Group ID"] for item in result] == [
        "G0035",
        "G0026",
    ]
