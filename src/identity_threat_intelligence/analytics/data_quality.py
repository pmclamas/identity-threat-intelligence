"""Analyze the quality and provenance of CTI relationships."""

import json
from identity_threat_intelligence.database.database import DATABASE_FILE
from identity_threat_intelligence.database.readonly import (
    open_readonly_connection,
)


def analyze_relationship_references() -> dict:
    """Calculate external reference coverage for MITRE relationships."""

    with open_readonly_connection(DATABASE_FILE) as connection:

        rows = connection.execute(
            """
            SELECT external_references
            FROM mitre_actor_technique_relationships
            """
        ).fetchall()

    total = len(rows)

    with_references = 0
    without_references = 0
    total_references = 0
    with_urls = 0

    for row in rows:

        references = json.loads(row[0] or "[]")

        if not isinstance(references, list):
            raise ValueError(
                "External references must be stored as a JSON list."
            )

        if references:
            with_references += 1
        else:
            without_references += 1

        total_references += len(references)

        if any(
            isinstance(reference, dict)
            and reference.get("url")
            for reference in references
        ):
            with_urls += 1

    coverage = (
        (with_references / total) * 100
        if total
        else 0.0
    )

    url_coverage = (
        (with_urls / total) * 100
        if total
        else 0.0
    )

    return {
        "total_relationships": total,
        "with_references": with_references,
        "without_references": without_references,
        "total_external_references": total_references,
        "with_urls": with_urls,
        "reference_coverage_percent": round(coverage, 2),
        "url_coverage_percent": round(url_coverage, 2),
    }


def main() -> None:
    """Display relationship reference coverage."""

    results = analyze_relationship_references()

    print("\nCTI DATA QUALITY REPORT")
    print("-" * 50)

    for key, value in results.items():
        print(f"{key:<35} {value}")


if __name__ == "__main__":
    main()
