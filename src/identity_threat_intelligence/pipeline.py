"""Orchestrate the Identity Threat Intelligence ingestion pipeline."""

import logging
import sqlite3

from identity_threat_intelligence.database.database import (
    DATABASE_FILE,
    import_techniques,
    initialize_database,
)
from identity_threat_intelligence.ingestion.mitre_attack import (
    INPUT_FILE,
    OUTPUT_FILE,
    extract_techniques,
    load_attack_data,
    save_techniques,
)
from identity_threat_intelligence.validation.techniques import (
    validate_techniques,
)
from identity_threat_intelligence.database.migrate import (
    apply_migrations,
)
from identity_threat_intelligence.enrichment.persistence import (
    run_enrichment,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

logger = logging.getLogger(__name__)


def run_pipeline() -> None:
    """Execute the complete ATT&CK ingestion pipeline."""

    logger.info("Starting Identity Threat Intelligence pipeline.")

    # Stage 1: Check the source dataset.
    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"ATT&CK dataset not found: {INPUT_FILE}. "
            "Download the Enterprise ATT&CK dataset first."
        )

    logger.info("Loading MITRE ATT&CK dataset.")

    # Stage 2: Load the source data.
    bundle = load_attack_data(INPUT_FILE)
    objects = bundle.get("objects", [])

    if not objects:
        raise ValueError("The ATT&CK bundle contains no objects.")

    logger.info("Loaded %s STIX objects.", len(objects))

    # Stage 3: Extract identity-related techniques.
    techniques = extract_techniques(bundle)

    logger.info(
        "Extracted %s identity-related techniques.",
        len(techniques),
    )

    # Stage 4: Validate the normalized records.
    validate_techniques(techniques)

    logger.info("Technique validation passed.")

    # Stage 5: Save the normalized dataset.
    save_techniques(techniques, OUTPUT_FILE)

    logger.info("Normalized dataset saved to %s.", OUTPUT_FILE)

    # Stage 6: Initialize the database schema.
    initialize_database()

    # Stage 7: Persist the normalized techniques.
    imported = import_techniques()

    # Stage 8: Verify the database contents.
    with sqlite3.connect(DATABASE_FILE) as connection:
        database_count = connection.execute(
            "SELECT COUNT(*) FROM techniques"
        ).fetchone()[0]

    if database_count < imported:
        raise RuntimeError(
            "Database verification failed: "
            "fewer techniques are stored than expected."
        )

    logger.info(
        "Database verification passed: %s techniques stored.",
        database_count,
    )
    # Stage 9: Apply database migrations.
    logger.info("Applying database migrations.")
    apply_migrations()

    # Stage 10: Enrich threat intelligence data.
    logger.info("Starting threat intelligence enrichment.")
    run_enrichment()

    logger.info("Threat intelligence enrichment completed.")
    logger.info("Pipeline completed successfully.")

def main() -> None:
    """Run the pipeline and report failures."""
    try:
        run_pipeline()
    except Exception:
        logger.exception("Pipeline failed.")
        raise


if __name__ == "__main__":
    main()
