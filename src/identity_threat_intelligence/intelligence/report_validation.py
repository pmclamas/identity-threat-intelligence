
"""Validate enriched intelligence reports against the JSON Schema."""

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from identity_threat_intelligence.ingestion.mitre_attack import (
    PROJECT_ROOT,
)


SCHEMA_FILE = (
    PROJECT_ROOT
    / "schemas"
    / "intelligence-report.schema.json"
)


def load_report_schema() -> dict[str, Any]:
    """Load and verify the versioned intelligence report schema."""

    if not SCHEMA_FILE.is_file():
        raise FileNotFoundError(
            f"Intelligence report schema not found: {SCHEMA_FILE}"
        )

    with SCHEMA_FILE.open("r", encoding="utf-8") as file:
        schema = json.load(file)

    Draft202012Validator.check_schema(schema)

    return schema


def validate_report_schema(report: dict[str, Any]) -> None:
    """Raise ValidationError if the report violates the schema."""

    schema = load_report_schema()

    validator = Draft202012Validator(schema)
    validator.validate(report)


def main() -> None:
    """Generate and structurally validate an enriched report."""

    from identity_threat_intelligence.intelligence.enrichment import (
        generate_enriched_report,
    )

    report = generate_enriched_report()

    validate_report_schema(report)

    print("REPORT SCHEMA VALIDATION")
    print("-" * 60)
    print("Schema version:", report["schema_version"])
    print("Total findings:", report["total_findings"])
    print("Result: PASS")


if __name__ == "__main__":
    main()