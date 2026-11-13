"""Unified engine for generating structured intelligence findings."""

import json

from identity_threat_intelligence.intelligence.models import (
    IntelligenceFinding,
)

from identity_threat_intelligence.intelligence.findings import (
    generate_cooccurrence_findings,
)

from identity_threat_intelligence.intelligence.category_findings import (
    generate_category_findings,
)

from identity_threat_intelligence.intelligence.similarity_findings import (
    generate_similarity_findings,
)


class IntelligenceEngine:
    """Coordinate generation of different intelligence finding types."""

    def generate_findings(
        self,
        cooccurrence_limit: int = 10,
        similarity_limit: int = 10,
        min_shared: int = 2,
    ) -> list[IntelligenceFinding]:
        """Generate and combine all supported intelligence findings."""

        findings = []

        findings.extend(
            generate_cooccurrence_findings(
                limit=cooccurrence_limit,
                min_shared=min_shared,
            )
        )

        findings.extend(
            generate_category_findings()
        )

        findings.extend(
            generate_similarity_findings(
                limit=similarity_limit,
                min_shared=min_shared,
            )
        )

        identifiers = [
            finding.finding_id
            for finding in findings
        ]

        if len(identifiers) != len(set(identifiers)):
            raise ValueError(
                "Duplicate intelligence finding identifiers detected."
            )

        return findings


    def build_report(
        self,
        findings: list[IntelligenceFinding],
    ) -> dict:
        """Build a structured report from existing findings."""

        counts = {
            "technique_cooccurrence": 0,
            "identity_category": 0,
            "actor_similarity": 0,
        }

        for finding in findings:
            counts[finding.finding_type] += 1

        return {
            "project": "Identity Threat Intelligence Analytics Platform",
            "report_type": "Intelligence Findings Report",
            "version": "1.0",
            "total_findings": len(findings),
            "finding_counts": counts,
            "findings": [
                finding.to_dict()
                for finding in findings
            ],
            "methodology": (
                "Findings are generated deterministically "
                "from MITRE ATT&CK analytical results."
            ),
            "limitations": [
                (
                    "Findings describe documented "
                    "ATT&CK associations."
                ),
                (
                    "They do not establish incident-level "
                    "relationships, causality, or attack frequency."
                ),
                (
                    "Findings are not organization-specific "
                    "risk assessments."
                ),
            ],
        }

    def generate_report(
        self,
        cooccurrence_limit: int = 10,
        similarity_limit: int = 10,
        min_shared: int = 2,
    ) -> dict:
        """Generate findings once and build a structured report."""

        findings = self.generate_findings(
            cooccurrence_limit=cooccurrence_limit,
            similarity_limit=similarity_limit,
            min_shared=min_shared,
        )

        return self.build_report(findings)



def main() -> None:
    """Generate and display the unified intelligence report."""

    engine = IntelligenceEngine()

    report = engine.generate_report()

    print(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
