"""Central service interface for Identity Threat Intelligence analytics.

Provides a unified access layer for analytical modules.

This service is designed for reuse by future API,
dashboard, and intelligence reporting components.
"""

import json

from identity_threat_intelligence.analytics import (
    engine,
    similarity,
    shared_techniques,
    identity_categories,
    cooccurrence,
)

MAX_QUERY_LIMIT = 100

class AnalyticsService:
    """Provide a unified interface to the analytics engine."""


    @staticmethod
    def _validate_limit(limit: int) -> None:
        """Validate a positive integer within the supported query limit."""

        if type(limit) is not int or limit < 1:
            raise ValueError(
                "Limit must be a positive integer."
            )

        if limit > MAX_QUERY_LIMIT:
            raise ValueError(
                f"Limit must not exceed {MAX_QUERY_LIMIT}."
            )

    @staticmethod
    def _validate_identifier(identifier: str) -> None:
        """Validate a non-empty ATT&CK identifier."""

        if (
            not isinstance(identifier, str)
            or not identifier.strip()
        ):
            raise ValueError(
                "ATT&CK identifier must be a non-empty string."
            )

    def get_overview(self) -> dict:
        """Return the general analytics report."""

        return engine.generate_analytics_report()

    def get_actor_profile(
        self,
        actor_id: str,
    ) -> dict | None:
        """Return an adversary group profile."""

        self._validate_identifier(actor_id)

        return engine.get_actor_profile(actor_id)

    def get_top_actors(
        self,
        limit: int = 10,
    ) -> list[dict]:
        """Return adversary groups ranked by technique coverage."""

        self._validate_limit(limit)

        return engine.get_top_actors(limit=limit)

    def get_top_techniques(
        self,
        limit: int = 10,
    ) -> list[dict]:
        """Return techniques ranked by documented actor associations."""

        self._validate_limit(limit)

        return engine.get_top_techniques(limit=limit)

    def get_actor_similarity(
        self,
        actor_a: str,
        actor_b: str,
    ) -> dict:
        """Compare two adversary groups using their ATT&CK techniques."""

        self._validate_identifier(actor_a)
        self._validate_identifier(actor_b)

        return similarity.compare_actors(
            actor_a,
            actor_b,
        )

    def get_similar_actor_pairs(
        self,
        limit: int = 10,
        min_shared: int = 2,
    ) -> list[dict]:
        """Return the most similar adversary group pairs."""

        self._validate_limit(limit)
        self._validate_limit(min_shared)

        return similarity.get_most_similar_actor_pairs(
            limit=limit,
            min_shared=min_shared,
        )

    def get_shared_techniques(
        self,
        actor_a: str,
        actor_b: str,
    ) -> list[dict]:
        """Return techniques documented for both adversary groups."""

        self._validate_identifier(actor_a)
        self._validate_identifier(actor_b)

        return (
            shared_techniques.get_shared_techniques_between_actors(
                actor_a,
                actor_b,
            )
        )

    def get_actors_by_technique(
        self,
        technique_id: str,
    ) -> list[dict]:
        """Return adversary groups associated with a technique."""

        self._validate_identifier(technique_id)

        return shared_techniques.get_actors_by_technique(
            technique_id
        )

    def get_shared_technique_report(self) -> dict:
        """Return the shared-technique analysis report."""

        return shared_techniques.generate_shared_technique_report()

    def get_identity_categories(self) -> dict:
        """Return identity attack category analytics."""

        return identity_categories.generate_category_report()

    def get_category_distribution(self) -> list[dict]:
        """Return technique and actor coverage by category."""

        return identity_categories.get_category_distribution()

    def get_category_techniques(
        self,
        category_id: str,
    ) -> dict:
        """Return techniques mapped to an identity attack category."""

        self._validate_identifier(category_id)

        return identity_categories.get_category_techniques(
            category_id
        )

    def get_technique_cooccurrence(
        self,
        technique_a: str,
        technique_b: str,
    ) -> dict:
        """Calculate co-occurrence between two techniques."""

        self._validate_identifier(technique_a)
        self._validate_identifier(technique_b)

        return cooccurrence.calculate_cooccurrence(
            technique_a,
            technique_b,
        )

    def get_top_cooccurrences(
        self,
        limit: int = 10,
        min_shared: int = 2,
        hierarchy_mode: str = "different_families",
    ) -> list[dict]:
        """Return ranked technique pairs with hierarchy filtering."""

        self._validate_limit(limit)
        self._validate_limit(min_shared)

        valid_modes = {
            "all",
            "exclude_parent_child",
            "different_families",
        }

        if hierarchy_mode not in valid_modes:
            raise ValueError(
                f"Invalid hierarchy mode: {hierarchy_mode}"
            )

        return cooccurrence.get_top_cooccurring_pairs(
            limit=limit,
            min_shared=min_shared,
            hierarchy_mode=hierarchy_mode,
        )

    def get_full_report(self) -> dict:
        """Generate a consolidated analytics report."""

        return {
            "project": "Identity Threat Intelligence Analytics Platform",
            "report_type": "Consolidated Analytics Report",
            "version": "1.0",
            "overview": self.get_overview(),
            "shared_techniques": self.get_shared_technique_report(),
            "identity_categories": self.get_identity_categories(),
            "cooccurrence": {
                "hierarchy_mode": "different_families",
                "top_pairs": self.get_top_cooccurrences(
                    limit=10,
                    min_shared=2,
                    hierarchy_mode="different_families",
                ),
            },
            "limitations": [
                (
                    "Results reflect documented MITRE ATT&CK "
                    "group-technique associations."
                ),
                (
                    "Technique co-occurrence does not establish "
                    "temporal sequence or causality."
                ),
                (
                    "ATT&CK documentation coverage varies "
                    "between adversary groups."
                ),
                (
                    "Analytical rankings are not direct "
                    "measurements of attack prevalence or risk."
                ),
            ],
        }


def main() -> None:
    """Generate and display the consolidated analytics report."""

    service = AnalyticsService()

    report = service.get_full_report()

    print(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
