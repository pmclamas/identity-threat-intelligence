
"""Verify that refresh extraction reuses the supplied selection."""

from identity_threat_intelligence.enrichment import correlations
from identity_threat_intelligence.ingestion import (
    mitre_attack,
    refresh_preparation,
)


def test_extract_techniques_uses_supplied_selection(monkeypatch):
    """An explicit selection must avoid loading the catalog again."""

    selection = {
        "T1078": {
            "category": "ACCOUNT_ABUSE",
            "rationale": "Valid account abuse",
        }
    }

    def unexpected_load():
        raise AssertionError("Catalog was loaded again.")

    monkeypatch.setattr(
        mitre_attack,
        "load_technique_selection",
        unexpected_load,
    )

    bundle = {
        "objects": [{
            "type": "attack-pattern",
            "id": "attack-pattern--test",
            "name": "Valid Accounts",
            "description": "Test description",
            "external_references": [{
                "source_name": "mitre-attack",
                "external_id": "T1078",
                "url": "https://attack.mitre.org/techniques/T1078/",
            }],
        }]
    }

    result = mitre_attack.extract_techniques(
        bundle,
        selection=selection,
    )

    assert len(result) == 1
    assert result[0]["attack_id"] == "T1078"


def test_correlations_receive_supplied_selection(monkeypatch):
    """Relationship extraction must forward the selection."""

    selection = {
        "T1078": {
            "category": "ACCOUNT_ABUSE",
            "rationale": "Valid account abuse",
        }
    }

    received = []

    def fake_extract_techniques(bundle, selection=None):
        received.append(selection)
        return [{"attack_id": "T1078"}]

    monkeypatch.setattr(
        correlations,
        "extract_techniques",
        fake_extract_techniques,
    )

    monkeypatch.setattr(
        correlations,
        "extract_threat_actors",
        lambda bundle: [{
            "attack_id": "G0001",
            "stix_id": "intrusion-set--test",
            "name": "Test Group",
        }],
    )

    bundle = {
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--test",
                "external_references": [{
                    "source_name": "mitre-attack",
                    "external_id": "T1078",
                }],
            },
            {
                "type": "relationship",
                "id": "relationship--test",
                "relationship_type": "uses",
                "source_ref": "intrusion-set--test",
                "target_ref": "attack-pattern--test",
            },
        ]
    }

    result = correlations.extract_actor_technique_relationships(
        bundle,
        selection=selection,
    )

    assert received == [selection]
    assert len(result) == 1
    assert result[0]["technique_attack_id"] == "T1078"


def test_refresh_preparation_forwards_one_selection(monkeypatch):
    """Both extraction paths must receive the same selection object."""

    selection = {
        "T1078": {
            "category": "ACCOUNT_ABUSE",
            "rationale": "Valid account abuse",
        }
    }

    received = []

    def fake_techniques(bundle, selection=None):
        received.append(selection)
        return [{"attack_id": "T1078"}]

    def fake_relationships(bundle, selection=None):
        received.append(selection)
        return [{
            "actor_attack_id": "G0001",
            "technique_attack_id": "T1078",
            "relationship_stix_id": "relationship--test",
        }]

    monkeypatch.setattr(
        refresh_preparation,
        "extract_techniques",
        fake_techniques,
    )
    monkeypatch.setattr(
        refresh_preparation,
        "extract_actor_technique_relationships",
        fake_relationships,
    )
    monkeypatch.setattr(
        refresh_preparation,
        "extract_threat_actors",
        lambda bundle: [{"attack_id": "G0001"}],
    )
    monkeypatch.setattr(
        refresh_preparation,
        "validate_techniques",
        lambda techniques: None,
    )

    prepared = refresh_preparation.prepare_refresh_data(
        {"objects": []},
        selection=selection,
    )

    assert len(prepared["relationships"]) == 1
    assert len(received) == 2
    assert all(item is selection for item in received)