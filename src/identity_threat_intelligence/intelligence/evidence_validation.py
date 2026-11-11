import re
from uuid import UUID

"""Validate traceability and integrity of intelligence evidence."""

from typing import Any

from identity_threat_intelligence.intelligence.enrichment import (
    generate_enriched_report,
)

#Função verifica se o identificador é uma string que começa por relationship--, que contém UUID válido e que não contém caracteres adicionais.
_STIX_RELATIONSHIP_PATTERN = re.compile(
    r"relationship--"
    r"[0-9a-f]{8}-"
    r"[0-9a-f]{4}-"
    r"[0-9a-f]{4}-"
    r"[0-9a-f]{4}-"
    r"[0-9a-f]{12}"
)


def is_valid_stix_relationship_id(value: object) -> bool:
    """Validate the canonical structure of a STIX relationship ID."""

    if not isinstance(value, str):
        return False

    if _STIX_RELATIONSHIP_PATTERN.fullmatch(value) is None:
        return False

    uuid_part = value.removeprefix("relationship--")

    try:
        parsed_uuid = UUID(uuid_part)
    except ValueError:
        return False

    return str(parsed_uuid) == uuid_part


def validate_evidence_integrity(
    report: dict[str, Any],
) -> dict[str, Any]:
    """Audit STIX evidence attached to intelligence findings."""

    records = []
    missing_stix_ids = []
    invalid_stix_ids = []
    mismatched_associations = []
    missing_descriptions = []
    records_without_external_references = []

    for finding in report["findings"]:
        traceability = finding["traceability"]

        if traceability["mapping_status"] != "completed":
            continue

        for record in traceability["evidence_records"]:
            records.append(record)

            relationship_id = record["relationship_stix_id"]

            if not relationship_id:
                missing_stix_ids.append(finding["finding_id"])

            elif not is_valid_stix_relationship_id(relationship_id):
                invalid_stix_ids.append(relationship_id)

            if not record.get("description"):
                missing_descriptions.append(
                    relationship_id
                )

            if not record.get("external_references"):
                records_without_external_references.append(
                    relationship_id
                )

            actor_id = record["actor"]["attack_id"]
            technique_id = record["technique"]["attack_id"]

            if finding["finding_type"] == "identity_category":

                allowed_techniques = {
                    mapping["technique_id"]
                    for mapping in traceability["technique_mappings"]
                }

                allowed_actors = set(traceability["actor_ids"])

                association_valid = (
                    technique_id in allowed_techniques
                    and actor_id in allowed_actors
                )

            else:
                association_valid = (
                    actor_id in finding["actors"]
                    and technique_id in finding["techniques"]
                )

            if not association_valid:
                mismatched_associations.append(
                    {
                        "finding_id": finding["finding_id"],
                        "relationship_stix_id": relationship_id,
                        "actor_id": actor_id,
                        "technique_id": technique_id,
                    }
                )

    unique_stix_ids = {
        record["relationship_stix_id"]
        for record in records
        if record["relationship_stix_id"]
    }

    return {
        "total_evidence_occurrences": len(records),
        "unique_stix_relationships": len(unique_stix_ids),
        "reused_evidence_occurrences": (
            len(records) - len(unique_stix_ids)
        ),
        "missing_stix_id_count": len(missing_stix_ids),
        "invalid_stix_id_count": len(invalid_stix_ids),
        "mismatched_association_count": len(
            mismatched_associations
        ),
        "missing_description_count": len(
            missing_descriptions
        ),
        "without_external_references_count": len(
            records_without_external_references
        ),
        "mismatched_associations": mismatched_associations,
        "validation_scope": (
            "Evidence records attached to supported findings only."
        ),
    }


def main() -> None:
    """Print the evidence integrity audit."""

    report = generate_enriched_report()

    audit = validate_evidence_integrity(report)

    print("\nEVIDENCE INTEGRITY AUDIT")
    print("-" * 65)

    for key, value in audit.items():
        if key != "mismatched_associations":
            print(f"{key}: {value}")

    if audit["mismatched_associations"]:
        print("\nMismatched associations:")
        for mismatch in audit["mismatched_associations"]:
            print(mismatch)


if __name__ == "__main__":
    main()
