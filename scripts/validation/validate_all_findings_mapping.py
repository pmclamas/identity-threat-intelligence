"""Validate evidence mapping across all intelligence findings."""

from collections import Counter

from identity_threat_intelligence.intelligence.enrichment import (
    generate_enriched_report,
)


def main() -> None:
    report = generate_enriched_report()
    summary = report["traceability_summary"]

    print("\nALL FINDINGS EVIDENCE MAPPING")
    print("-" * 65)

    for key, value in summary.items():
        print(f"{key}: {value}")

    status_counts = Counter(
        finding["traceability"]["mapping_status"]
        for finding in report["findings"]
    )

    print("\nMapping statuses:")
    for status, count in sorted(status_counts.items()):
        print(f"  {status}: {count}")

    print("\nCategory findings:")
    for finding in report["findings"]:
        if finding["finding_type"] != "identity_category":
            continue

        mapping = finding["traceability"]

        print(
            f"  {mapping['category_id']:<22} "
            f"techniques={mapping['technique_count']:<3} "
            f"actors={mapping['actor_count']:<3} "
            f"associations={mapping['expected_associations']:<4} "
            f"coverage={mapping['coverage_ratio']}"
        )

    assert summary["total_findings"] == 28
    assert summary["mapped_findings"] == 28
    assert summary["unsupported_findings"] == 0
    assert summary["mapped_findings_without_associations"] == 1
    assert summary["missing_associations"] == 0

    print("\nPASS: all 28 findings have implemented evidence mapping.")


if __name__ == "__main__":
    main()