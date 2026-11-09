"""Regression tests for pipeline import safety."""

import importlib
from unittest.mock import patch


def test_pipeline_import_does_not_run_migrations_or_enrichment():
    """Importing the pipeline must not execute mutating stages."""

    with (
        patch(
            "identity_threat_intelligence.database.migrate.apply_migrations"
        ) as migrations,
        patch(
            "identity_threat_intelligence.enrichment.persistence.run_enrichment"
        ) as enrichment,
    ):
        pipeline = importlib.import_module(
            "identity_threat_intelligence.pipeline"
        )

        importlib.reload(pipeline)

        migrations.assert_not_called()
        enrichment.assert_not_called()
