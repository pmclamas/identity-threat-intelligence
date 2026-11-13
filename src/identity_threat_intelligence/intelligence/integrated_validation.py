
"""Run independent validation checks on enriched intelligence reports."""

import json
from typing import Any, Callable

from jsonschema import ValidationError

from identity_threat_intelligence.ingestion.mitre_attack import (
    INPUT_FILE,
    load_attack_data,
)
from identity_threat_intelligence.intelligence.enrichment import (
    generate_enriched_report,
)
from identity_threat_intelligence.intelligence.report_validation import (
    validate_report_schema,
)
from identity_threat_intelligence.intelligence.report_consistency import (
    validate_report_consistency,
)
from identity_threat_intelligence.intelligence.evidence_validation import (
    validate_evidence_integrity,
)
from identity_threat_intelligence.intelligence.provenance_validation import (
    validate_source_provenance,
)


INTEGRITY_ERROR_FIELDS = (
    "missing_stix_id_count",
    "invalid_stix_id_count",
    "mismatched_association_count",
    "missing_description_count",
    "without_external_references_count",
)


def validate_integrated_report(
    report: dict[str, Any],
    bundle: dict[str, Any],
) -> dict[str, Any]:
    """Run four checks independently and fail closed on errors."""

    checks: dict[str, dict[str, Any]] = {}

    def run_check(
        name: str,
        validator: Callable[[], dict[str, Any]],
        success_condition: Callable[[dict[str, Any]], bool],
    ) -> None:
        try:
            details = validator()
            passed = success_condition(details)

            checks[name] = {
                "status": "passed" if passed else "failed",
                "details": details,
            }
        except Exception as exc:
            checks[name] = {
                "status": "error",
                "error_type": type(exc).__name__,
                "message": str(exc),
            }

    def check_schema() -> dict[str, Any]:
        validate_report_schema(report)
        return {
            "schema_version": report["schema_version"],
        }

    def check_integrity() -> dict[str, Any]:
        return validate_evidence_integrity(report)

    def check_provenance() -> dict[str, Any]:
        return validate_source_provenance(report, bundle)

    run_check(
        "schema",
        check_schema,
        lambda details: details["schema_version"] == "1.0.0",
    )

    run_check(
        "consistency",
        lambda: validate_report_consistency(report),
        lambda details: (
            details["is_consistent"] is True
            and details["issue_count"] == 0
        ),
    )

    run_check(
        "evidence_integrity",
        check_integrity,
        lambda details: (
            all(
                details[field] == 0
                for field in INTEGRITY_ERROR_FIELDS
            )
            and details["total_evidence_occurrences"]
            == report["traceability_summary"]["evidence_records"]
        ),
    )

    run_check(
        "source_provenance",
        check_provenance,
        lambda details: (
            details["failed_evidence_occurrences"] == 0
            and details["verified_evidence_occurrences"]
            == details["checked_evidence_occurrences"]
            and details["checked_evidence_occurrences"]
            == report["traceability_summary"]["evidence_records"]
        ),
    )

    expected_checks = (
        "schema",
        "consistency",
        "evidence_integrity",
        "source_provenance",
    )

    passed = sum(
        checks[name]["status"] == "passed"
        for name in expected_checks
    )

    return {
        "is_valid": passed == len(expected_checks),
        "total_checks": len(expected_checks),
        "passed_checks": passed,
        "failed_checks": len(expected_checks) - passed,
        "checks": checks,
        "validation_scope": (
            "Structural validity, internal consistency, "
            "evidence integrity, and consistency with the "
            "supplied STIX source bundle."
        ),
    }


def main() -> None:
    """Generate and validate a report using the original STIX bundle."""

    report = generate_enriched_report()

    try:
        bundle = load_attack_data(INPUT_FILE)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"STIX bundle loading failed: {exc}")
        raise SystemExit(1) from exc

    audit = validate_integrated_report(report, bundle)

    print("\nINTEGRATED REPORT VALIDATION")
    print("-" * 65)

    for name, result in audit["checks"].items():
        print(f"{name}: {result['status'].upper()}")

        if result["status"] == "error":
            print(
                f"  {result['error_type']}: {result['message']}"
            )

    print("-" * 65)
    print("Checks passed:", audit["passed_checks"])
    print("Checks failed:", audit["failed_checks"])
    print("Overall valid:", audit["is_valid"])

    if not audit["is_valid"]:
        for name, result in audit["checks"].items():
            if result["status"] == "failed":
                print(f"\n{name} details:")
                print(json.dumps(result["details"], indent=2))

        raise SystemExit(1)


if __name__ == "__main__":
    main()