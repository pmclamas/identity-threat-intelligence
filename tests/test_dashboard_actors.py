
"""Tests for Threat Actor Analysis profile preparation."""

import pytest

from identity_threat_intelligence.dashboard.views.actors import (
    build_actor_profile,
    normalize_actor_id,
    build_actor_similarity,
    build_shared_actor_techniques,
    build_similar_actor_pairs,
)


@pytest.fixture
def actor_profile():
    return {
        "attack_id": "G0016",
        "name": "APT29",
        "description": "Threat group description.",
        "aliases": ["APT29", "Cozy Bear"],
        "source": "MITRE ATT&CK",
        "techniques": [
            {
                "attack_id": "T1078",
                "name": "Valid Accounts",
                "tactics": "initial-access, persistence",
            }
        ],
        "technique_count": 1,
    }


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("G0016", "G0016"),
        ("g0016", "G0016"),
        (" G0016 ", "G0016"),
    ],
)
def test_normalize_actor_id(value, expected):
    assert normalize_actor_id(value) == expected


@pytest.mark.parametrize(
    "invalid_id",
    [
        "",
        "G001",
        "G00166",
        "INVALID",
        "T1078",
        None,
    ],
)
def test_invalid_actor_id(invalid_id):
    with pytest.raises(
        ValueError,
        match="Invalid ATT&CK actor identifier",
    ):
        normalize_actor_id(invalid_id)


def test_build_actor_profile(actor_profile):
    result = build_actor_profile(actor_profile)

    assert result["attack_id"] == "G0016"
    assert result["name"] == "APT29"
    assert result["technique_count"] == 1
    assert len(result["aliases"]) == 2
    assert result["techniques"][0] == {
        "ATT&CK ID": "T1078",
        "Technique": "Valid Accounts",
        "Tactics": "Initial Access, Persistence",
    }


def test_empty_techniques(actor_profile):
    actor_profile["techniques"] = []
    actor_profile["technique_count"] = 0

    result = build_actor_profile(actor_profile)

    assert result["techniques"] == []
    assert result["technique_count"] == 0


def test_inconsistent_technique_count(actor_profile):
    actor_profile["technique_count"] = 2

    with pytest.raises(
        ValueError,
        match="Inconsistent threat actor technique count",
    ):
        build_actor_profile(actor_profile)


@pytest.mark.parametrize(
    "change",
    [
        {"attack_id": "INVALID"},
        {"name": ""},
        {"description": None},
        {"aliases": "APT29"},
        {"aliases": ["APT29", ""]},
        {"source": ""},
        {"techniques": None},
        {"technique_count": -1},
        {"technique_count": True},
    ],
)
def test_invalid_actor_profile(actor_profile, change):
    actor_profile.update(change)

    with pytest.raises(
        ValueError,
        match="Invalid threat actor profile",
    ):
        build_actor_profile(actor_profile)


@pytest.mark.parametrize(
    "invalid_technique",
    [
        None,
        {},
        {
            "attack_id": "INVALID",
            "name": "Valid Accounts",
            "tactics": "initial-access",
        },
        {
            "attack_id": "T1078",
            "name": "",
            "tactics": "initial-access",
        },
        {
            "attack_id": "T1078",
            "name": "Valid Accounts",
            "tactics": None,
        },
    ],
)
def test_invalid_actor_technique(
    actor_profile,
    invalid_technique,
):
    actor_profile["techniques"] = [invalid_technique]

    with pytest.raises(
        ValueError,
        match="Invalid threat actor technique",
    ):
        build_actor_profile(actor_profile)


@pytest.fixture
def actor_similarity():
    return {
        "actor_a": "G0016",
        "actor_b": "G0007",
        "techniques_actor_a": 11,
        "techniques_actor_b": 9,
        "shared_techniques_count": 6,
        "union_techniques_count": 14,
        "shared_techniques": [
            "T1078",
            "T1110",
            "T1110.003",
            "T1555",
            "T1555.003",
            "T1098",
        ],
        "similarity_score": 0.4286,
    }


def test_build_actor_similarity(actor_similarity):
    result = build_actor_similarity(actor_similarity)

    assert result["actor_a"] == "G0016"
    assert result["actor_b"] == "G0007"
    assert result["shared_techniques_count"] == 6
    assert result["similarity_percent"] == pytest.approx(42.86)


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [
        ("actor_a", "INVALID"),
        ("actor_b", None),
        ("techniques_actor_a", -1),
        ("techniques_actor_b", True),
        ("shared_techniques_count", "6"),
        ("union_techniques_count", -1),
        ("similarity_score", 1.5),
        ("similarity_score", None),
        ("shared_techniques", "T1078"),
    ],
)
def test_invalid_similarity_fields(
    actor_similarity,
    field,
    invalid_value,
):
    actor_similarity[field] = invalid_value

    with pytest.raises(
        ValueError,
        match="Invalid actor similarity data",
    ):
        build_actor_similarity(actor_similarity)


def test_inconsistent_similarity_count(actor_similarity):
    actor_similarity["shared_techniques_count"] = 7

    with pytest.raises(
        ValueError,
        match="Inconsistent actor similarity data",
    ):
        build_actor_similarity(actor_similarity)


def test_build_shared_actor_techniques():
    result = build_shared_actor_techniques(
        [
            {
                "technique_id": "T1078",
                "technique_name": "Valid Accounts",
            }
        ]
    )

    assert result == [
        {
            "ATT&CK ID": "T1078",
            "Technique": "Valid Accounts",
        }
    ]


def test_empty_shared_actor_techniques():
    assert build_shared_actor_techniques([]) == []


@pytest.mark.parametrize(
    "invalid_item",
    [
        None,
        {},
        {"technique_id": "INVALID", "technique_name": "Valid Accounts"},
        {"technique_id": "T1078", "technique_name": ""},
    ],
)
def test_invalid_shared_actor_technique(invalid_item):
    with pytest.raises(
        ValueError,
        match="Invalid shared technique item",
    ):
        build_shared_actor_techniques([invalid_item])


def test_invalid_shared_techniques_collection():
    with pytest.raises(
        ValueError,
        match="Invalid shared techniques data",
    ):
        build_shared_actor_techniques(None) # type: ignore


@pytest.fixture
def similar_pair():
    return {
        "actor_a": "G0038",
        "actor_b": "G0069",
        "shared_techniques_count": 2,
        "shared_techniques": ["T1555", "T1555.003"],
        "similarity_score": 1.0,
    }


def test_build_similar_actor_pairs(similar_pair):
    result = build_similar_actor_pairs([similar_pair])

    assert result == [
        {
            "Actor A": "G0038",
            "Actor B": "G0069",
            "Shared Techniques": 2,
            "Similarity (%)": 100.0,
            "ATT&CK Techniques": "T1555, T1555.003",
        }
    ]


def test_empty_similar_actor_pairs():
    assert build_similar_actor_pairs([]) == []


def test_similar_pairs_preserve_order(similar_pair):
    second = {
        "actor_a": "G0016",
        "actor_b": "G0007",
        "shared_techniques_count": 1,
        "shared_techniques": ["T1078"],
        "similarity_score": 0.4286,
    }

    result = build_similar_actor_pairs(
        [similar_pair, second]
    )

    assert result[0]["Actor A"] == "G0038"
    assert result[1]["Actor A"] == "G0016"
    assert result[1]["Similarity (%)"] == 42.86


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [
        ("actor_a", "INVALID"),
        ("actor_b", None),
        ("shared_techniques_count", -1),
        ("shared_techniques_count", True),
        ("shared_techniques", None),
        ("similarity_score", 1.5),
        ("similarity_score", "0.5"),
    ],
)
def test_invalid_similar_pair_fields(
    similar_pair,
    field,
    invalid_value,
):
    similar_pair[field] = invalid_value

    with pytest.raises(
        ValueError,
        match="Invalid similar actor pair",
    ):
        build_similar_actor_pairs([similar_pair])


def test_similar_pair_rejects_same_actor(similar_pair):
    similar_pair["actor_b"] = similar_pair["actor_a"]

    with pytest.raises(
        ValueError,
        match="Invalid similar actor pair",
    ):
        build_similar_actor_pairs([similar_pair])


def test_similar_pair_rejects_incorrect_count(similar_pair):
    similar_pair["shared_techniques_count"] = 3

    with pytest.raises(
        ValueError,
        match="Inconsistent similar actor pair",
    ):
        build_similar_actor_pairs([similar_pair])


def test_similar_pair_rejects_duplicate_techniques(similar_pair):
    similar_pair["shared_techniques"] = ["T1555", "T1555"]

    with pytest.raises(
        ValueError,
        match="Inconsistent similar actor pair",
    ):
        build_similar_actor_pairs([similar_pair])


def test_similar_pair_rejects_invalid_technique(similar_pair):
    similar_pair["shared_techniques"] = [
        "T1555",
        "INVALID",
    ]

    with pytest.raises(
        ValueError,
        match="Inconsistent similar actor pair",
    ):
        build_similar_actor_pairs([similar_pair])


def test_invalid_similar_pairs_collection():
    with pytest.raises(
        ValueError,
        match="Invalid similar actor pairs data",
    ):
        build_similar_actor_pairs(None) # type: ignore


def test_similarity_rejects_incorrect_union(actor_similarity):
    actor_similarity["union_techniques_count"] = 15

    with pytest.raises(
        ValueError,
        match="Inconsistent actor similarity data",
    ):
        build_actor_similarity(actor_similarity)


def test_similarity_rejects_incorrect_score(actor_similarity):
    actor_similarity["similarity_score"] = 0.8

    with pytest.raises(
        ValueError,
        match="Inconsistent actor similarity data",
    ):
        build_actor_similarity(actor_similarity)


def test_similarity_rejects_duplicate_techniques(actor_similarity):
    actor_similarity["shared_techniques"] = [
        "T1078",
        "T1078",
        "T1110.003",
        "T1555",
        "T1555.003",
        "T1098",
    ]

    with pytest.raises(
        ValueError,
        match="Inconsistent actor similarity data",
    ):
        build_actor_similarity(actor_similarity)


def test_similarity_accepts_zero_union(actor_similarity):
    actor_similarity.update(
        {
            "techniques_actor_a": 0,
            "techniques_actor_b": 0,
            "shared_techniques_count": 0,
            "union_techniques_count": 0,
            "shared_techniques": [],
            "similarity_score": 0.0,
        }
    )

    result = build_actor_similarity(actor_similarity)

    assert result["similarity_percent"] == 0.0
