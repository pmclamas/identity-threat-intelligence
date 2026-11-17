
"""Prepare and validate ATT&CK records before a database refresh."""

from typing import Any

from identity_threat_intelligence.enrichment.correlations import (
    extract_actor_technique_relationships,
)
from identity_threat_intelligence.enrichment.threat_actors import (
    extract_threat_actors,
)
from identity_threat_intelligence.ingestion.mitre_attack import (
    extract_techniques,
)
from identity_threat_intelligence.validation.techniques import (
    validate_techniques,
)


def prepare_refresh_data(
    bundle: dict[str, Any],
    selection: dict[str, dict[str, str]] | None = None,
) -> dict[str, list[dict]]:
    """Extract and validate records using one technique selection."""

    if selection is None:
        techniques = extract_techniques(bundle)
    else:
        techniques = extract_techniques(
            bundle,
            selection=selection,
        )

    validate_techniques(techniques)

    all_actors = extract_threat_actors(bundle)

    if selection is None:
        relationships = extract_actor_technique_relationships(bundle)
    else:
        relationships = extract_actor_technique_relationships(
            bundle,
            selection=selection,
        )

    if not relationships:
        raise ValueError("No ATT&CK actor-technique relationships found.")

    technique_ids = {
        technique["attack_id"]
        for technique in techniques
    }

    actors_by_id = {
        actor["attack_id"]: actor
        for actor in all_actors
    }

    if len(actors_by_id) != len(all_actors):
        raise ValueError("Duplicate ATT&CK threat actor IDs.")

    relevant_actor_ids = set()
    relationship_ids = set()

    for relationship in relationships:
        actor_id = relationship["actor_attack_id"]
        technique_id = relationship["technique_attack_id"]
        relationship_id = relationship["relationship_stix_id"]

        if actor_id not in actors_by_id:
            raise ValueError(f"Unknown threat actor: {actor_id}")

        if technique_id not in technique_ids:
            raise ValueError(f"Unknown technique: {technique_id}")

        if not isinstance(relationship_id, str) or not relationship_id:
            raise ValueError("Missing STIX relationship identifier.")

        if relationship_id in relationship_ids:
            raise ValueError(
                f"Duplicate STIX relationship: {relationship_id}"
            )

        relevant_actor_ids.add(actor_id)
        relationship_ids.add(relationship_id)

    relevant_actors = [
        actor
        for actor in all_actors
        if actor["attack_id"] in relevant_actor_ids
    ]

    return {
        "techniques": techniques,
        "actors": relevant_actors,
        "relationships": relationships,
    }