
"""Validate intelligence evidence against the original STIX bundle."""

from typing import Any

from identity_threat_intelligence.ingestion.mitre_attack import (
    get_attack_id,
)
from identity_threat_intelligence.intelligence.evidence_validation import (
    is_valid_stix_relationship_id,
)


def validate_source_provenance(
    report: dict[str, Any],
    bundle: dict[str, Any],
) -> dict[str, Any]:
    """Verify attached evidence against the original ATT&CK objects."""

    objects_by_id: dict[str, dict] = {}
    duplicate_source_ids: set[str] = set()

    for obj in bundle.get("objects", []):
        object_id = obj.get("id")
        if not isinstance(object_id, str):
            continue

        if object_id in objects_by_id:
            duplicate_source_ids.add(object_id)
        else:
            objects_by_id[object_id] = obj

    def is_active(obj: dict) -> bool:
        return not (
            obj.get("revoked", False)
            or obj.get("x_mitre_deprecated", False)
        )

    checked = 0
    verified = 0
    verified_relationships_ids: set[str] = set()
    issues: list[dict[str, Any]] = []

    for finding in report["findings"]:
        traceability = finding["traceability"]

        if traceability["mapping_status"] != "completed":
            continue

        for record in traceability["evidence_records"]:
            checked += 1

            relationship_id = record.get("relationship_stix_id")
            errors: list[str] = []

            if not is_valid_stix_relationship_id(relationship_id):
                errors.append("invalid_relationship_id")

            relationship = objects_by_id.get(relationship_id)

            if relationship_id in duplicate_source_ids:
                errors.append("ambiguous_relationship_id")

            if relationship is None:
                errors.append("relationship_not_found")

            else:
                if relationship.get("type") != "relationship":
                    errors.append("wrong_relationship_object_type")

                if relationship.get("relationship_type") != "uses":
                    errors.append("wrong_relationship_type")

                if not is_active(relationship):
                    errors.append("inactive_relationship")

                actor = record.get("actor") or {}
                technique = record.get("technique") or {}

                source_ref = relationship.get("source_ref")
                target_ref = relationship.get("target_ref")

                if source_ref != actor.get("stix_id"):
                    errors.append("actor_source_ref_mismatch")

                source_obj = objects_by_id.get(source_ref)

                if source_ref in duplicate_source_ids:
                    errors.append("ambiguous_source_object")

                if source_obj is None:
                    errors.append("actor_source_not_found")
                else:
                    if source_obj.get("type") != "intrusion-set":
                        errors.append("wrong_actor_object_type")
                    if not is_active(source_obj):
                        errors.append("inactive_actor")
                    if get_attack_id(source_obj) != actor.get("attack_id"):
                        errors.append("actor_attack_id_mismatch")

                target_obj = objects_by_id.get(target_ref)

                if target_ref in duplicate_source_ids:
                    errors.append("ambiguous_target_object")

                if target_obj is None:
                    errors.append("technique_target_not_found")
                else:
                    if target_obj.get("type") != "attack-pattern":
                        errors.append("wrong_technique_object_type")
                    if not is_active(target_obj):
                        errors.append("inactive_technique")
                    if get_attack_id(target_obj) != technique.get("attack_id"):
                        errors.append("technique_attack_id_mismatch")

                if record.get("description") != relationship.get(
                    "description"
                ):
                    errors.append("description_mismatch")

                if record.get("external_references") != relationship.get(
                    "external_references", []
                ):
                    errors.append("external_references_mismatch")

            if errors:
                issues.append({
                    "finding_id": finding["finding_id"],
                    "relationship_stix_id": relationship_id,
                    "errors": errors,
                })
            else:
                verified += 1
                verified_relationships_ids.add(relationship_id)

    return {
        "checked_evidence_occurrences": checked,
        "verified_evidence_occurrences": verified,
        "failed_evidence_occurrences": len(issues),
        "verification_ratio": (
            round(verified / checked, 4)
            if checked
            else None
        ),
        # Cada relação apenas é contabilizada como verificada quando a sua validação termina sem erros.
        "unique_verified_relationships": len(
            verified_relationships_ids
        ),
        "issues": issues,
        "validation_scope": (
            "Attached evidence in supported findings, checked "
            "against the supplied STIX bundle."
        ),
    }
