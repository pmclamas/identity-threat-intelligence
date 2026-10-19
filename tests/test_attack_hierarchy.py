"""Tests for MITRE ATT&CK hierarchy utilities."""

import pytest

from identity_threat_intelligence.analytics.attack_hierarchy import (
    are_same_family,
    classify_technique_pair,
    get_parent_technique_id,
    is_parent_child_pair,
    is_subtechnique,
    parse_technique_id,
)


def test_parse_parent_technique():
    """Parent technique IDs must be parsed correctly."""

    result = parse_technique_id("T1078")

    assert result["parent_id"] == "T1078"
    assert result["is_subtechnique"] is False


def test_parse_subtechnique():
    """Subtechnique IDs must identify their parent."""

    result = parse_technique_id("T1078.002")

    assert result["parent_id"] == "T1078"
    assert result["is_subtechnique"] is True
    assert result["subtechnique_number"] == "002"


def test_parent_technique_id():
    """Parent IDs must be extracted correctly."""

    assert (
        get_parent_technique_id("T1555.003")
        == "T1555"
    )


def test_is_subtechnique():
    """Subtechniques must be distinguished from parents."""

    assert is_subtechnique("T1078.004")
    assert not is_subtechnique("T1078")


def test_same_family():
    """Parent and child must belong to the same family."""

    assert are_same_family(
        "T1078",
        "T1078.002",
    )


def test_different_families():
    """Unrelated technique families must be distinguished."""

    assert not are_same_family(
        "T1078",
        "T1110.003",
    )


def test_parent_child_pair():
    """Parent-child relationships must be identified."""

    assert is_parent_child_pair(
        "T1555",
        "T1555.003",
    )


def test_sibling_subtechniques():
    """Sibling subtechniques must not be parent-child pairs."""

    assert not is_parent_child_pair(
        "T1078.002",
        "T1078.004",
    )


def test_pair_classification():
    """Technique pairs must receive the correct classification."""

    assert classify_technique_pair(
        "T1078",
        "T1078.002",
    ) == "parent_child"

    assert classify_technique_pair(
        "T1078.002",
        "T1078.004",
    ) == "same_family"

    assert classify_technique_pair(
        "T1078",
        "T1110.003",
    ) == "different_families"


def test_identical_techniques():
    """Identical IDs must be classified separately."""

    assert classify_technique_pair(
        "T1078",
        "T1078",
    ) == "identical"


def test_invalid_technique_id():
    """Invalid ATT&CK technique IDs must be rejected."""

    with pytest.raises(ValueError):
        parse_technique_id("INVALID")
