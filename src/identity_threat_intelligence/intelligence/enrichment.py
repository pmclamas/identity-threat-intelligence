"""Enrich intelligence findings with traceable STIX evidence."""

import json
from typing import Any

from identity_threat_intelligence.intelligence.engine import (
    IntelligenceEngine,
)
from identity_threat_intelligence.intelligence.evidence_mapping import (
    map_finding_evidence,
)
from identity_threat_intelligence.intelligence.models import (
    IntelligenceFinding,
)
from identity_threat_intelligence.intelligence.report_provenance import (
    generate_report_provenance,
)

def enrich_finding(
    finding: IntelligenceFinding,
) -> dict[str, Any]:
    """Return a finding with its evidence mapping attached."""

    enriched = finding.to_dict()

    enriched["traceability"] = map_finding_evidence(finding)

    return enriched


def generate_enriched_report(
    cooccurrence_limit: int = 10,
    similarity_limit: int = 10,
    min_shared: int = 2,
) -> dict[str, Any]:
    """Generate a unified report with STIX evidence traceability."""

    engine = IntelligenceEngine()

    findings = engine.generate_findings(
        cooccurrence_limit=cooccurrence_limit,
        similarity_limit=similarity_limit,
        min_shared=min_shared,
    )

    report = engine.build_report(findings)

    enriched_findings = [
        enrich_finding(finding)
        for finding in findings
    ]

    supported = [
        finding
        for finding in enriched_findings
        if finding["traceability"]["mapping_status"] == "completed"
    ]

    unsupported = [
        finding
        for finding in enriched_findings
        if finding["traceability"]["mapping_status"] == "not_supported"
    ]

    expected = sum(
        finding["traceability"]["expected_associations"]
        for finding in supported
    )

    covered = sum(
        finding["traceability"]["covered_associations"]
        for finding in supported
    )

    missing = sum(
        finding["traceability"]["missing_associations"]
        for finding in supported
    )

    evidence_records = sum(
        len(finding["traceability"]["evidence_records"])
        for finding in supported
    )

    empty_mappings = [
        finding
        for finding in supported
        if finding["traceability"]["expected_associations"] == 0
    ]

    report["findings"] = enriched_findings

    report["traceability_summary"] = {
        "total_findings": len(enriched_findings),
        "mapped_findings": len(supported),
        "unsupported_findings": len(unsupported),
        "mapped_findings_without_associations": len(empty_mappings),
        "expected_associations": expected,
        "covered_associations": covered,
        "missing_associations": missing,
        "evidence_records": evidence_records,
        "coverage_ratio": (
            round(covered / expected, 4)
            if expected
            else None
        ),
        "coverage_scope": (
            "All finding types with implemented mapping. "
            "Coverage measures documented association retrieval, "
            "not source completeness or analytical confidence. "
            "Findings without associations contribute no pairs."
        ),
    }

    report["provenance"] = generate_report_provenance(
        cooccurrence_limit=cooccurrence_limit,
        similarity_limit=similarity_limit,
        min_shared=min_shared,
    )

    report["schema_version"] = "1.0.0"

    return report


def main() -> None:
    """Print the enriched intelligence report as JSON."""

    report = generate_enriched_report()

    print(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
