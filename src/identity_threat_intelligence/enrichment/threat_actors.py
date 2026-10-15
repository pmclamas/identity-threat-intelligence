"""Extract threat actor groups from MITRE ATT&CK STIX data."""

from identity_threat_intelligence.ingestion.mitre_attack import (
    INPUT_FILE,
    load_attack_data,
)


def get_attack_group_id(obj: dict) -> str | None:
    """Extract a MITRE ATT&CK group ID from a STIX intrusion set."""

    for reference in obj.get("external_references", []):

        if reference.get("source_name") == "mitre-attack":
            return reference.get("external_id")

    return None


def extract_threat_actors(bundle: dict) -> list[dict]:
    """Extract active ATT&CK intrusion sets."""

    actors = []

    for obj in bundle.get("objects", []):

        if obj.get("type") != "intrusion-set":
            continue

        if obj.get("revoked", False):
            continue

        if obj.get("x_mitre_deprecated", False):
            continue

        attack_id = get_attack_group_id(obj)

        if not attack_id:
            continue

        actors.append(
            {
                "stix_id": obj.get("id"),
                "attack_id": attack_id,
                "name": obj.get("name", ""),
                "description": obj.get("description", ""),
                "aliases": obj.get("aliases", []),
            }
        )

    actors.sort(key=lambda actor: actor["attack_id"])

    return actors


def main() -> None:
    """Extract and display ATT&CK threat actor statistics."""

    bundle = load_attack_data(INPUT_FILE)

    actors = extract_threat_actors(bundle)

    print(f"Active ATT&CK intrusion sets: {len(actors)}")

    print("\nFIRST 10 GROUPS")
    print("-" * 60)

    for actor in actors[:10]:

        print(
            f"{actor['attack_id']:<10} "
            f"{actor['name']}"
        )


if __name__ == "__main__":
    main()
