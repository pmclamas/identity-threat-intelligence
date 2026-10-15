"""Tests for ATT&CK threat actor and identity technique correlations."""

from identity_threat_intelligence.enrichment.correlations import (
    extract_actor_technique_relationships,
)

from identity_threat_intelligence.enrichment.threat_actors import (
    extract_threat_actors,
)

from identity_threat_intelligence.ingestion.mitre_attack import (
    INPUT_FILE,
    load_attack_data,
)

from identity_threat_intelligence.ingestion.technique_selection import (
    load_technique_selection,
)


def test_threat_actor_extraction():
    """The ATT&CK dataset should contain active intrusion sets."""

    bundle = load_attack_data(INPUT_FILE)

    actors = extract_threat_actors(bundle)

    assert len(actors) > 0

    for actor in actors:
        assert actor["stix_id"]
        assert actor["attack_id"]
        assert actor["name"]


def test_correlations_use_selected_techniques():
    """Every correlation must reference a selected identity technique."""

    bundle = load_attack_data(INPUT_FILE)

    correlations = extract_actor_technique_relationships(bundle)

    selected_ids = set(load_technique_selection())

    assert len(correlations) > 0

    for correlation in correlations:

        assert correlation["technique_attack_id"] in selected_ids


def test_correlations_reference_known_actors():
    """Every correlation must reference an extracted intrusion set."""

    bundle = load_attack_data(INPUT_FILE)

    actors = extract_threat_actors(bundle)

    correlations = extract_actor_technique_relationships(bundle)

    known_actor_ids = {
        actor["attack_id"]
        for actor in actors
    }

    for correlation in correlations:

        assert correlation["actor_attack_id"] in known_actor_ids


def test_correlations_have_stix_relationship_ids():
    """Every correlation must retain its STIX relationship identifier."""

    bundle = load_attack_data(INPUT_FILE)

    correlations = extract_actor_technique_relationships(bundle)

    for correlation in correlations:

        assert correlation["relationship_stix_id"]
