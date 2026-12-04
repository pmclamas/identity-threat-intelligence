
"""HTTP client for the Identity Threat Intelligence dashboard."""

from typing import Any

import httpx

from identity_threat_intelligence.dashboard.config import (
    DashboardSettings,
)


DEFAULT_TIMEOUT_SECONDS = 10.0


class APIClientError(Exception):
    """Represent a failed request to the FastAPI backend."""

    def __init__(
        self,
        message: str,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code


class APIClient:
    """Provide read-only HTTP access to the analytics API."""

    def __init__(
        self,
        settings: DashboardSettings,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._client = httpx.Client(
            base_url=settings.api_base_url,
            timeout=DEFAULT_TIMEOUT_SECONDS,
            transport=transport,
        )

    def get(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
    ) -> Any:
        """Execute a GET request and return decoded JSON."""

        try:
            response = self._client.get(
                path,
                params=params,
            )
            response.raise_for_status()

        except httpx.HTTPStatusError as exc:
            status_code = exc.response.status_code

            raise APIClientError(
                f"API request failed (HTTP {status_code}).",
                status_code=status_code,
            ) from exc

        except httpx.TimeoutException as exc:
            raise APIClientError(
                "The API request timed out."
            ) from exc

        except httpx.RequestError as exc:
            raise APIClientError(
                "Unable to communicate with the API."
            ) from exc

        try:
            return response.json()

        except ValueError as exc:
            raise APIClientError(
                "The API returned an invalid JSON response."
            ) from exc

    def health(self) -> Any:
        """Retrieve the API health response."""

        return self.get("/health")


    def get_overview(self) -> dict[str, Any]:
        """Retrieve the identity threat intelligence overview."""

        return self.get("/api/v1/analytics/overview")

    def get_top_techniques(
        self,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """Retrieve the top identity-related ATT&CK techniques."""

        return self.get(
            "/api/v1/analytics/top-techniques",
            params={"limit": limit},
        )

    def get_top_actors(
        self,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """Retrieve the top identity-related threat actors."""

        return self.get(
            "/api/v1/analytics/top-actors",
            params={"limit": limit},
        )

    def get_category_distribution(
        self,
    ) -> list[dict[str, Any]]:
        """Retrieve the identity attack category distribution."""

        return self.get(
            "/api/v1/analytics/category-distribution"
        )

    def get_identity_categories(self) -> dict[str, Any]:
        """Retrieve the identity attack categories analytics report."""

        return self.get(
            "/api/v1/analytics/identity-categories"
        )

    def get_category_techniques(
        self,
        category_id: str,
    ) -> dict[str, Any]:
        """Retrieve ATT&CK techniques mapped to an identity category."""

        return self.get(
            "/api/v1/analytics/"
            f"identity-categories/{category_id}/techniques"
        )

    def get_actor_profile(
        self,
        actor_id: str,
    ) -> dict[str, Any]:
        """Retrieve an identity-focused threat actor profile."""

        return self.get(f"/api/v1/actors/{actor_id}")

    def get_actor_similarity(
        self,
        actor_a: str,
        actor_b: str,
    ) -> dict[str, Any]:
        """Compare two ATT&CK threat actors."""

        return self.get(
            "/api/v1/actors/similarity",
            params={
                "actor_a": actor_a,
                "actor_b": actor_b,
            },
        )

    def get_shared_actor_techniques(
        self,
        actor_a: str,
        actor_b: str,
    ) -> list[dict[str, Any]]:
        """Retrieve ATT&CK techniques shared by two actors."""

        return self.get(
            "/api/v1/actors/shared-techniques",
            params={
                "actor_a": actor_a,
                "actor_b": actor_b,
            },
        )

    def get_similar_actor_pairs(
        self,
        limit: int = 10,
        min_shared: int = 2,
    ) -> list[dict[str, Any]]:
        """Retrieve the most similar ATT&CK actor pairs."""

        return self.get(
            "/api/v1/actors/similar-pairs",
            params={
                "limit": limit,
                "min_shared": min_shared,
            },
        )

    def get_technique_cooccurrence(
        self,
        technique_a: str,
        technique_b: str,
    ) -> dict[str, Any]:
        """Retrieve co-occurrence metrics for two ATT&CK techniques."""

        return self.get(
            "/api/v1/techniques/cooccurrence",
            params={
                "technique_a": technique_a,
                "technique_b": technique_b,
            },
        )

    def get_top_technique_cooccurrences(
        self,
        limit: int = 10,
        min_shared: int = 2,
        hierarchy_mode: str = "different_families",
    ) -> list[dict[str, Any]]:
        """Retrieve ranked ATT&CK technique co-occurrence pairs."""

        return self.get(
            "/api/v1/techniques/top-cooccurrences",
            params={
                "limit": limit,
                "min_shared": min_shared,
                "hierarchy_mode": hierarchy_mode,
            },
        )

    def get_technique_actors(
        self,
        technique_id: str,
    ) -> list[dict[str, Any]]:
        """Retrieve threat actors associated with an ATT&CK technique."""

        return self.get(
            f"/api/v1/techniques/{technique_id}/actors"
        )

    def close(self) -> None:
        """Release the underlying HTTP client resources."""

        self._client.close()

    def __enter__(self) -> "APIClient":
        return self

    def __exit__(
        self,
        exc_type: object,
        exc_value: object,
        traceback: object,
    ) -> None:
        self.close()
