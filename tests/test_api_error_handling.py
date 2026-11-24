
"""Security regression tests for public API error responses."""

import pytest
from fastapi.testclient import TestClient

from identity_threat_intelligence.api.errors import (
    ACTOR_NOT_FOUND,
    DATABASE_UNAVAILABLE,
    DATA_SOURCE_UNAVAILABLE,
    INVALID_COOCCURRENCE_PARAMETERS,
    SAME_TECHNIQUE_COMPARISON,
    TECHNIQUE_NOT_FOUND,
)
from identity_threat_intelligence.api.main import create_app
from identity_threat_intelligence.api.routers.analytics import (
    get_analytics_service,
)


UNAVAILABLE_CASES = [
    ("/api/v1/analytics/overview", {}, DATABASE_UNAVAILABLE),
    ("/api/v1/analytics/top-techniques", {}, DATABASE_UNAVAILABLE),
    ("/api/v1/analytics/top-actors", {}, DATABASE_UNAVAILABLE),
    (
        "/api/v1/analytics/identity-categories",
        {},
        DATA_SOURCE_UNAVAILABLE,
    ),
    (
        "/api/v1/analytics/category-distribution",
        {},
        DATA_SOURCE_UNAVAILABLE,
    ),
    (
        "/api/v1/analytics/shared-techniques",
        {},
        DATABASE_UNAVAILABLE,
    ),
    ("/api/v1/actors/similar-pairs", {}, DATABASE_UNAVAILABLE),
    (
        "/api/v1/actors/similarity",
        {"actor_a": "G0016", "actor_b": "G0007"},
        DATABASE_UNAVAILABLE,
    ),
    (
        "/api/v1/actors/shared-techniques",
        {"actor_a": "G0016", "actor_b": "G0007"},
        DATABASE_UNAVAILABLE,
    ),
    ("/api/v1/actors/G0016", {}, DATABASE_UNAVAILABLE),
    (
        "/api/v1/techniques/cooccurrence",
        {"technique_a": "T1078", "technique_b": "T1110.003"},
        DATABASE_UNAVAILABLE,
    ),
    (
        "/api/v1/techniques/top-cooccurrences",
        {},
        DATABASE_UNAVAILABLE,
    ),
    (
        "/api/v1/techniques/T1078/actors",
        {},
        DATABASE_UNAVAILABLE,
    ),
]


def make_client(service):
    """Create an application with an overridden analytics dependency."""

    app = create_app()
    app.dependency_overrides[get_analytics_service] = (
        lambda: service
    )
    return app


@pytest.mark.parametrize(
    ("path", "params", "expected_detail"),
    UNAVAILABLE_CASES,
)
def test_unavailable_data_sources_return_safe_503(
    path,
    params,
    expected_detail,
):
    """Unavailable data sources must not expose internal paths."""

    class UnavailableService:
        def __getattr__(self, name):
            def unavailable(*args, **kwargs):
                raise FileNotFoundError(
                    "/internal/private/identity.db"
                )

            return unavailable

    app = make_client(UnavailableService())

    with TestClient(app) as client:
        response = client.get(path, params=params)

    assert response.status_code == 503
    assert response.json() == {
        "detail": expected_detail
    }
    assert "/internal/private/" not in response.text


def test_unknown_actor_similarity_returns_safe_404():
    """Unknown actor errors must not expose service details."""

    class UnknownActorService:
        def get_actor_similarity(self, actor_a, actor_b):
            raise ValueError(
                "Unknown actor: /internal/private/G9999"
            )

    app = make_client(UnknownActorService())

    with TestClient(app) as client:
        response = client.get(
            "/api/v1/actors/similarity",
            params={
                "actor_a": "G0016",
                "actor_b": "G9999",
            },
        )

    assert response.status_code == 404
    assert response.json() == {
        "detail": ACTOR_NOT_FOUND
    }
    assert "/internal/private/" not in response.text


def test_unknown_actor_profile_returns_safe_404():
    """An absent actor profile must produce the documented 404."""

    class MissingProfileService:
        def get_actor_profile(self, actor_id):
            return None

    app = make_client(MissingProfileService())

    with TestClient(app) as client:
        response = client.get(
            "/api/v1/actors/G9999"
        )

    assert response.status_code == 404
    assert response.json() == {
        "detail": ACTOR_NOT_FOUND
    }


def test_unknown_technique_returns_safe_404():
    """Unknown techniques must not expose service exception text."""

    class UnknownTechniqueService:
        def get_technique_cooccurrence(
            self,
            technique_a,
            technique_b,
        ):
            raise ValueError(
                "Unknown or unassociated technique: "
                "/internal/private/T9999"
            )

    app = make_client(UnknownTechniqueService())

    with TestClient(app) as client:
        response = client.get(
            "/api/v1/techniques/cooccurrence",
            params={
                "technique_a": "T1078",
                "technique_b": "T9999",
            },
        )

    assert response.status_code == 404
    assert response.json() == {
        "detail": TECHNIQUE_NOT_FOUND
    }
    assert "/internal/private/" not in response.text


def test_same_technique_returns_safe_422():
    """Comparing a technique with itself must be rejected."""

    class UnusedService:
        def get_technique_cooccurrence(self, *args, **kwargs):
            raise AssertionError("Service must not be called")

    app = make_client(UnusedService())

    with TestClient(app) as client:
        response = client.get(
            "/api/v1/techniques/cooccurrence",
            params={
                "technique_a": "T1078",
                "technique_b": "T1078",
            },
        )

    assert response.status_code == 422
    assert response.json() == {
        "detail": SAME_TECHNIQUE_COMPARISON
    }


def test_invalid_ranking_service_parameters_return_safe_422():
    """Service validation errors must not leak internal details."""

    class InvalidRankingService:
        def get_top_cooccurrences(self, **kwargs):
            raise ValueError(
                "Internal ranking error at /internal/private/"
            )

    app = make_client(InvalidRankingService())

    with TestClient(app) as client:
        response = client.get(
            "/api/v1/techniques/top-cooccurrences"
        )

    assert response.status_code == 422
    assert response.json() == {
        "detail": INVALID_COOCCURRENCE_PARAMETERS
    }
    assert "/internal/private/" not in response.text
