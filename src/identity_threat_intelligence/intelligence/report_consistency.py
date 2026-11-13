
"""Check internal consistency of structurally valid intelligence reports."""

from collections import Counter
from typing import Any


FINDING_TYPES = (
    "technique_cooccurrence",
    "identity_category",
    "actor_similarity",
)


def validate_report_consistency(
    report: dict[str, Any],
) -> dict[str, Any]:
    """Check counts and associations without modifying the report.

    The report must first pass JSON Schema validation.
    This function does not verify external STIX source provenance.
    """

    issues: list[str] = []
    checks = 0

    def check(condition: bool, message: str) -> None:
        nonlocal checks
        checks += 1
        if not condition:
            issues.append(message)

    findings = report["findings"]
    summary = report["traceability_summary"]

    check(
        report["total_findings"] == len(findings),
        "Report total_findings does not match findings length.",
    )

    identifiers = [f["finding_id"] for f in findings]

    check(
        len(identifiers) == len(set(identifiers)),
        "Duplicate finding identifiers detected.",
    )

    actual_counts = Counter(
        finding["finding_type"] for finding in findings
    )

    for finding_type in FINDING_TYPES:
        check(
            report["finding_counts"][finding_type]
            == actual_counts[finding_type],
            f"Incorrect finding count: {finding_type}.",
        )

    mapped = []
    unsupported = []

    for finding in findings:
        trace = finding["traceability"]
        finding_id = finding["finding_id"]

        check(
            trace["finding_id"] == finding_id,
            f"{finding_id}: traceability finding_id mismatch.",
        )

        check(
            trace["finding_type"] == finding["finding_type"],
            f"{finding_id}: traceability finding_type mismatch.",
        )

        status = trace["mapping_status"]

        if status == "not_supported":
            unsupported.append(finding)
            continue

        if status != "completed":
            check(False, f"{finding_id}: unknown mapping status.")
            continue

        mapped.append(finding)

        expected = trace["expected_associations"]
        covered = trace["covered_associations"]
        missing = trace["missing_associations"]
        evidence = trace["evidence_records"]

        check(
            expected == covered + missing,
            f"{finding_id}: association counts do not reconcile.",
        )

        check(
            missing == len(trace["missing_pairs"]),
            f"{finding_id}: missing_pairs count mismatch.",
        )

        check(
            len(evidence) >= covered,
            f"{finding_id}: fewer evidence records than covered pairs.",
        )

        expected_ratio = (
            round(covered / expected, 4)
            if expected
            else None
        )

        check(
            trace["coverage_ratio"] == expected_ratio,
            f"{finding_id}: incorrect coverage ratio.",
        )

        if finding["finding_type"] == "identity_category":
            check(
                trace["technique_count"]
                == len(trace["technique_ids"]),
                f"{finding_id}: technique count mismatch.",
            )

            check(
                trace["actor_count"]
                == len(trace["actor_ids"]),
                f"{finding_id}: actor count mismatch.",
            )

            check(
                {
                    item["technique_id"]
                    for item in trace["technique_mappings"]
                } == set(trace["technique_ids"]),
                f"{finding_id}: technique mappings do not reconcile.",
            )

    check(
        summary["total_findings"] == len(findings),
        "Summary total_findings mismatch.",
    )

    check(
        summary["mapped_findings"] == len(mapped),
        "Summary mapped_findings mismatch.",
    )

    check(
        summary["unsupported_findings"] == len(unsupported),
        "Summary unsupported_findings mismatch.",
    )

    empty_mappings = sum(
        f["traceability"]["expected_associations"] == 0
        for f in mapped
    )

    check(
        summary["mapped_findings_without_associations"]
        == empty_mappings,
        "Summary empty mappings mismatch.",
    )

    for field in (
        "expected_associations",
        "covered_associations",
        "missing_associations",
    ):
        actual = sum(
            finding["traceability"][field]
            for finding in mapped
        )

        check(
            summary[field] == actual,
            f"Summary {field} mismatch.",
        )

    actual_evidence = sum(
        len(finding["traceability"]["evidence_records"])
        for finding in mapped
    )

    check(
        summary["evidence_records"] == actual_evidence,
        "Summary evidence_records mismatch.",
    )

    expected = summary["expected_associations"]
    covered = summary["covered_associations"]

    expected_ratio = (
        round(covered / expected, 4)
        if expected
        else None
    )

    check(
        summary["coverage_ratio"] == expected_ratio,
        "Summary coverage_ratio mismatch.",
    )

    return {
        "is_consistent": not issues,
        "checks_performed": checks,
        "issue_count": len(issues),
        "issues": issues,
        "validation_scope": (
            "Internal consistency of structurally valid reports. "
            "External STIX provenance is validated separately."
        ),
    }