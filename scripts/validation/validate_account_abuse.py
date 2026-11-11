from identity_threat_intelligence.intelligence.category_evidence import (
    get_category_evidence,
)

result = get_category_evidence("ACCOUNT_ABUSE")

print("\nCATEGORY EVIDENCE MAPPING")
print("-" * 65)

for field in (
    "category_id",
    "category_name",
    "mapping_status",
    "technique_count",
    "actor_count",
    "expected_associations",
    "covered_associations",
    "missing_associations",
    "coverage_ratio",
):
    print(f"{field}: {result[field]}")

print("\nTaxonomy mappings:")
for mapping in result["technique_mappings"]:
    print(
        f"  {mapping['technique_id']}: "
        f"{mapping['rationale']}"
    )

print("\nTechniques without documented actors:")
print(result["techniques_without_actors"])

print("\nEvidence records:", len(result["evidence_records"]))
