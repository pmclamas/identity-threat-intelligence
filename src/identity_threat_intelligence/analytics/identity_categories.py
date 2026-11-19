"""Identity attack category classification and analytics."""

import csv
import json
from collections import defaultdict
from pathlib import Path

from identity_threat_intelligence.database.readonly import (
    open_readonly_connection,
)


PROJECT_ROOT = Path(__file__).resolve().parents[3]

REFERENCE_DIR = PROJECT_ROOT / "data" / "reference"

CATEGORIES_FILE = REFERENCE_DIR / "identity_attack_categories.csv"

MAPPINGS_FILE = REFERENCE_DIR / "identity_technique_categories.csv"


def load_categories() -> dict[str, dict]:
    """Load the project identity attack taxonomy."""

    categories = {}

    with CATEGORIES_FILE.open(
        "r",
        encoding="utf-8",
        newline="",
    ) as file:

        reader = csv.DictReader(file)

        for row in reader:

            category_id = row["category_id"]

            if category_id in categories:
                raise ValueError(
                    f"Duplicate category: {category_id}"
                )

            categories[category_id] = row

    return categories


def load_technique_categories() -> list[dict]:
    """Load and validate technique-category mappings."""

    categories = load_categories()

    mappings = []
    seen = set()

    with MAPPINGS_FILE.open(
        "r",
        encoding="utf-8",
        newline="",
    ) as file:

        reader = csv.DictReader(file)

        for row in reader:

            technique_id = row["technique_id"]
            category_id = row["category_id"]

            if category_id not in categories:
                raise ValueError(
                    f"Unknown category: {category_id}"
                )

            if not row["rationale"].strip():
                raise ValueError(
                    f"Missing rationale: {technique_id}"
                )

            key = (technique_id, category_id)

            if key in seen:
                raise ValueError(
                    f"Duplicate mapping: {key}"
                )

            seen.add(key)

            mappings.append(row)

    return mappings


def validate_category_coverage() -> dict:
    """Validate mappings against the SQLite technique catalog."""

    mappings = load_technique_categories()

    with open_readonly_connection() as connection:

        rows = connection.execute(
            "SELECT attack_id FROM techniques"
        ).fetchall()

    database_ids = {
        row["attack_id"]
        for row in rows
    }

    mapped_ids = {
        row["technique_id"]
        for row in mappings
    }

    missing = sorted(database_ids - mapped_ids)

    unknown = sorted(mapped_ids - database_ids)

    return {
        "total_techniques": len(database_ids),
        "classified_techniques": len(
            database_ids & mapped_ids
        ),
        "total_mappings": len(mappings),
        "missing_techniques": missing,
        "unknown_techniques": unknown,
        "valid": not missing and not unknown,
    }


def get_category_distribution() -> list[dict]:
    """Count distinct techniques and groups per identity category."""

    categories = load_categories()

    mappings = load_technique_categories()

    category_techniques = defaultdict(set)

    for mapping in mappings:

        category_techniques[
            mapping["category_id"]
        ].add(mapping["technique_id"])

    query = """
    SELECT DISTINCT
        t.attack_id AS technique_id,
        ta.attack_id AS actor_id

    FROM mitre_actor_technique_relationships AS r

    JOIN techniques AS t
        ON r.technique_id = t.id

    JOIN threat_actors AS ta
        ON r.actor_id = ta.id
    """

    with open_readonly_connection() as connection:
        relationships = connection.execute(query).fetchall()

    technique_actors = defaultdict(set)

    for row in relationships:

        technique_actors[
            row["technique_id"]
        ].add(row["actor_id"])

    results = []

    for category_id, category in categories.items():

        techniques = category_techniques.get(
            category_id,
            set(),
        )

        actors = set()

        for technique_id in techniques:
            actors.update(
                technique_actors.get(
                    technique_id,
                    set(),
                )
            )

        results.append(
            {
                "category_id": category_id,
                "category_name": category["category_name"],
                "technique_count": len(techniques),
                "actor_count": len(actors),
            }
        )

    return sorted(
        results,
        key=lambda item: (
            -item["actor_count"],
            item["category_id"],
        ),
    )


def generate_category_report() -> dict:
    """Generate a JSON-serializable identity category report."""

    return {
        "analysis": "Identity Attack Categories",
        "taxonomy": "Project-defined identity threat taxonomy",
        "coverage": validate_category_coverage(),
        "categories": get_category_distribution(),
        "limitations": [
            "Categories are project-defined, not official ATT&CK labels.",
            "Techniques may belong to multiple categories.",
            "Group counts are distinct within each category.",
            "Group counts must not be summed across categories.",
            "Results reflect documented ATT&CK relationships.",
            "Parent techniques and subtechniques are separate entries.",
        ],
    }


def main() -> None:
    """Display the identity attack category report."""

    print(
        json.dumps(
            generate_category_report(),
            indent=2,
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
