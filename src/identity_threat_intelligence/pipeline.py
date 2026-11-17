"""Orchestrate the Identity Threat Intelligence ingestion pipeline."""

import logging
from contextlib import closing

from identity_threat_intelligence.database.database import (
    DATABASE_FILE,
    get_connection,
)
from identity_threat_intelligence.ingestion.atomic_refresh import (
    execute_atomic_refresh,
)
from identity_threat_intelligence.ingestion.refresh_inputs import (
    prepare_refresh_inputs,
)
from identity_threat_intelligence.ingestion.mitre_attack import (
    OUTPUT_FILE,
)
from identity_threat_intelligence.ingestion.csv_publication import (
    stage_techniques_csv,
    publish_staged_csv,
    discard_staged_csv,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

logger = logging.getLogger(__name__)


def run_pipeline() -> None:
    """Execute the transactional ATT&CK ingestion pipeline."""

    logger.info("Starting Identity Threat Intelligence pipeline.")

    ingestion_id = run_refresh_pipeline()

    logger.info(
        "Pipeline completed successfully. Ingestion ID: %s",
        ingestion_id,
    )


def run_refresh_pipeline() -> int:
    """Refresh ATT&CK data and publish the normalized CSV.

    The SQLite refresh is atomic. CSV publication happens after
    commit and is not part of the SQLite transaction.
    """

    logger.info("Preparing ATT&CK refresh inputs.")

    prepared, metadata = prepare_refresh_inputs()

    if not DATABASE_FILE.is_file():
        raise FileNotFoundError(
            f"Refresh database not found: {DATABASE_FILE}. "
            "Initialize and migrate the database separately."
        )

    logger.info(
        "Prepared refresh: %s techniques, %s actors, %s relationships.",
        metadata["technique_count"],
        metadata["actor_count"],
        metadata["relationship_count"],
    )

    staged_csv = stage_techniques_csv(
        prepared["techniques"],
        OUTPUT_FILE,
    )

    try:
        with closing(get_connection()) as connection:
            ingestion_id = execute_atomic_refresh(
                connection,
                prepared,
                metadata,
            )

        logger.info(
            "ATT&CK refresh committed. Ingestion ID: %s",
            ingestion_id,
        )

        try:
            publish_staged_csv(
                staged_csv,
                OUTPUT_FILE,
            )
        except OSError as exc:
            raise RuntimeError(
                "SQLite refresh committed successfully "
                f"(ingestion ID: {ingestion_id}), "
                "but CSV publication failed. "
                "Database and CSV may be inconsistent; "
                "recovery is required."
            ) from exc

        logger.info(
            "Normalized CSV published to %s.",
            OUTPUT_FILE,
        )

        return ingestion_id

    finally:
        discard_staged_csv(staged_csv)


def main() -> None:
    """Run the pipeline and report failures."""
    try:
        run_pipeline()
    except Exception:
        logger.exception("Pipeline failed.")
        raise


if __name__ == "__main__":
    main()
