
"""Tests for pre-transaction ATT&CK refresh preparation."""

from copy import deepcopy

import pytest

from identity_threat_intelligence.ingestion import refresh_preparation


@pytest.fixture
def records():
    techniques = [{
        "attack_id": "T1078",
        "name": "Valid Accounts",
        "description": "Test",
        "tactics": "persistence",
        "url": "https://attack.mitre.org/techniques/T1078/",
        "is_subtechnique": False,
    }]

    actors = [{
        "attack_id": "G0001",
        "name": "Test Group",
        "stix_id": "intrusion-set--test",
        "description": "Test",
        "aliases": [],
    }]

    relationships = [{
        "actor_attack_id": "G0001",
        "technique_attack_id": "T1078",
        "relationship_stix_id": "relationship--test",
        "description": "Test",
        "external_references": [],
    }]

    return techniques, actors, relationships


def configure_extractors(monkeypatch, records):
    techniques, actors, relationships = records

    monkeypatch.setattr(
        refresh_preparation,
        "extract_techniques",
        lambda bundle: deepcopy(techniques),
    )
    monkeypatch.setattr(
        refresh_preparation,
        "extract_threat_actors",
        lambda bundle: deepcopy(actors),
    )
    monkeypatch.setattr(
        refresh_preparation,
        "extract_actor_technique_relationships",
        lambda bundle: deepcopy(relationships),
    )


def test_valid_refresh_data(monkeypatch, records):
    configure_extractors(monkeypatch, records)

    prepared = refresh_preparation.prepare_refresh_data({})

    assert len(prepared["techniques"]) == 1
    assert len(prepared["actors"]) == 1
    assert len(prepared["relationships"]) == 1


def test_unknown_actor_rejected(monkeypatch, records):
    records[2][0]["actor_attack_id"] = "G9999"
    configure_extractors(monkeypatch, records)

    with pytest.raises(ValueError, match="Unknown threat actor"):
        refresh_preparation.prepare_refresh_data({})


def test_unknown_technique_rejected(monkeypatch, records):
    records[2][0]["technique_attack_id"] = "T9999"
    configure_extractors(monkeypatch, records)

    with pytest.raises(ValueError, match="Unknown technique"):
        refresh_preparation.prepare_refresh_data({})


def test_duplicate_relationship_rejected(monkeypatch, records):
    records[2].append(deepcopy(records[2][0]))
    configure_extractors(monkeypatch, records)

    with pytest.raises(ValueError, match="Duplicate STIX relationship"):
        refresh_preparation.prepare_refresh_data({})