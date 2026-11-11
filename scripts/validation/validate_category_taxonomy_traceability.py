
"""Validate category traceability against the reference taxonomy."""

from identity_threat_intelligence.analytics.identity_categories import (
    load_categories,
    load_technique_categories,
)
from identity_threat_intelligence.intelligence.enrichment import (
    generate_enriched_report,
)


def main() -> None:
    categories = load_categories()
    mappings = load_technique_categories()
    report = generate_enriched_report()

    findings = [
        finding
        for finding in report["findings"]
        if finding["finding_type"] == "identity_category"
    ]

    assert len(findings) == len(categories) == 8

    verified = 0
    verified_mappings = 0

    print("\nCATEGORY TAXONOMY TRACEABILITY")
    print("-" * 75)

    for finding in findings:
        traceability = finding["traceability"]
        category_id = traceability["category_id"]

        assert category_id in categories
        assert traceability["mapping_status"] == "completed"
        assert finding["metrics"]["category_id"] == category_id

        reference = categories[category_id]

        assert (
            traceability["category_name"]
            == reference["category_name"]
        )
        assert (
            traceability["category_description"]
            == reference["description"]
        )

        expected_mappings = sorted(
            (
                {
                    "technique_id": item["technique_id"],
                    "rationale": item["rationale"],
                }
                for item in mappings
                if item["category_id"] == category_id
            ),
            key=lambda item: item["technique_id"],
        )

        assert traceability["technique_mappings"] == expected_mappings

        expected_ids = sorted(
            item["technique_id"]
            for item in expected_mappings
        )

        assert traceability["technique_ids"] == expected_ids
        assert traceability["technique_count"] == len(expected_ids)
        assert traceability["actor_count"] == finding["metrics"]["actor_count"]
        assert (
            traceability["technique_count"]
            == finding["metrics"]["technique_count"]
        )

        verified += 1
        verified_mappings += len(expected_mappings)

        print(
            f"{category_id:<22} "
            f"mappings={len(expected_mappings):<3} "
            "PASS"
        )

    assert {
        finding["traceability"]["category_id"]
        for finding in findings
    } == set(categories)

    assert verified_mappings == len(mappings)

    print("-" * 75)
    print("Categories verified:", verified)
    print("Technique-category mappings verified:", verified_mappings)
    print("PASS: category taxonomy traceability is consistent.")


if __name__ == "__main__":
    main()