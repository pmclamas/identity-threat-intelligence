"""Correlate ATT&CK intrusion sets with selected identity techniques."""

from identity_threat_intelligence.enrichment.threat_actors import (
    extract_threat_actors,
)

from identity_threat_intelligence.ingestion.mitre_attack import (
    INPUT_FILE,
    extract_techniques,
    get_attack_id,
    load_attack_data,
)


def extract_actor_technique_relationships(
    bundle: dict,
    selection: dict[str, dict[str, str]] | None = None,
) -> list[dict]:
    """Extract documented group-to-technique ATT&CK relationships."""

    actors = extract_threat_actors(bundle)

    if selection is None:
        techniques = extract_techniques(bundle)
    else:
        techniques = extract_techniques(
            bundle,
            selection=selection,
        )

    actor_stix_ids = {
        actor["stix_id"]: actor
        for actor in actors
    }

    actor_stix_ids = {
        actor["stix_id"]: actor
        for actor in actors
    }

    selected_attack_ids = {
        technique["attack_id"]
        for technique in techniques
    }

    technique_stix_ids = {}

    for obj in bundle.get("objects", []):

        if obj.get("type") != "attack-pattern":
            continue

        if obj.get("revoked", False):
            continue

        if obj.get("x_mitre_deprecated", False):
            continue

        attack_id = get_attack_id(obj)

        if attack_id in selected_attack_ids:

            technique_stix_ids[obj["id"]] = attack_id

    correlations = []

    for obj in bundle.get("objects", []):

        if obj.get("type") != "relationship":
            continue

        if obj.get("relationship_type") != "uses":
            continue

        if obj.get("revoked", False):
            continue

        if obj.get("x_mitre_deprecated", False):
            continue

        source_ref = obj.get("source_ref")
        target_ref = obj.get("target_ref")

        if source_ref not in actor_stix_ids:
            continue

        if target_ref not in technique_stix_ids:
            continue

        actor = actor_stix_ids[source_ref]

        correlations.append(
    {
        "actor_attack_id": actor["attack_id"],
        "actor_name": actor["name"],
        "technique_attack_id": technique_stix_ids[target_ref],
        "relationship_stix_id": obj.get("id"),
        "description": obj.get("description", ""),
        "external_references": obj.get("external_references", []),
        "source_ref": source_ref,
        "target_ref": target_ref,
    }
)

    correlations.sort(
        key=lambda item: (
            item["actor_attack_id"],
            item["technique_attack_id"],
        )
    )

    return correlations


def main() -> None:
    """Display identity-related ATT&CK group correlations."""

    bundle = load_attack_data(INPUT_FILE)

    correlations = extract_actor_technique_relationships(bundle)

    print(
        "Documented group-to-identity-technique relationships: "
        f"{len(correlations)}"
    )

    print("\nFIRST 20 RELATIONSHIPS")
    print("-" * 90)

    for relationship in correlations[:20]:

        print(
            f"{relationship['actor_attack_id']:<10} "
            f"{relationship['actor_name']:<25} "
            f"{relationship['technique_attack_id']}"
        )


if __name__ == "__main__":
    main()
