
"""HTTP contract tests for ATT&CK technique co-occurrence."""

import pytest
from fastapi.testclient import TestClient

from identity_threat_intelligence.api.main import create_app
from identity_threat_intelligence.api.routers.analytics import (
    get_analytics_service,
)
from identity_threat_intelligence.api.validators import (
    TECHNIQUE_ID_MAX_LENGTH,
    TECHNIQUE_ID_PATTERN,
)


COOCCURRENCE_PATH = "/api/v1/techniques/cooccurrence"
TOP_PATH = "/api/v1/techniques/top-cooccurrences"

VALID_PARAMS = {
    "technique_a": "T1078",
    "technique_b": "T1110.003",
}


@pytest.fixture
def api_context():
    """Create an isolated API client with deterministic analytics."""

    calls = []

    class StubAnalyticsService:
        def get_technique_cooccurrence(
            self,
            technique_a,
            technique_b,
        ):
            calls.append(
                ("cooccurrence", technique_a, technique_b)
            )

            if "T9999" in (technique_a, technique_b):
                raise ValueError(
                    "Unknown or unassociated technique: T9999"
                )

            return {
                "technique_a": technique_a,
                "technique_b": technique_b,
                "actors_technique_a": 47,
                "actors_technique_b": 11,
                "shared_actor_count": 6,
                "shared_actors": [
                    "G0007",
                    "G0016",
                    "G0032",
                    "G0064",
                    "G0114",
                    "G0122",
                ],
                "support": 0.0674,
                "jaccard_similarity": 0.1154,
            }

        def get_top_cooccurrences(
            self,
            limit=10,
            min_shared=2,
            hierarchy_mode="different_families",
        ):
            calls.append(
                ("top", limit, min_shared, hierarchy_mode)
            )

            hierarchy = (
                "parent_child"
                if hierarchy_mode == "all"
                else "different_families"
            )

            return [
                {
                    "technique_a": "T1078",
                    "technique_b": "T1110",
                    "hierarchy": hierarchy,
                    "shared_actor_count": 2,
                    "shared_actors": ["G0007", "G0016"],
                    "support": 0.0225,
                    "jaccard_similarity": 0.1,
                }
            ]

        def get_actors_by_technique(self, technique_id):
            calls.append(("actors", technique_id))
            return [
                {
                    "actor_id": "G0016",
                    "actor_name": "APT29",
                }
            ]

    app = create_app()
    app.dependency_overrides[get_analytics_service] = (
        lambda: StubAnalyticsService()
    )

    try:
        with TestClient(app) as client:
            yield client, calls
    finally:
        app.dependency_overrides.clear()


def test_cooccurrence_returns_expected_data(api_context):
    """A valid technique comparison must preserve its metrics."""

    client, _ = api_context

    response = client.get(
        COOCCURRENCE_PATH,
        params=VALID_PARAMS,
    )

    assert response.status_code == 200

    result = response.json()

    assert result["technique_a"] == "T1078"
    assert result["technique_b"] == "T1110.003"
    assert result["actors_technique_a"] == 47
    assert result["actors_technique_b"] == 11
    assert result["shared_actor_count"] == 6
    assert len(result["shared_actors"]) == 6
    assert result["support"] == 0.0674
    assert result["jaccard_similarity"] == 0.1154

    assert response.headers["content-type"] == "application/json"


def test_cooccurrence_forwards_identifiers(api_context):
    """Both technique IDs must reach the analytics service."""

    client, calls = api_context

    response = client.get(
        COOCCURRENCE_PATH,
        params=VALID_PARAMS,
    )

    assert response.status_code == 200
    assert calls == [
        ("cooccurrence", "T1078", "T1110.003")
    ]


def test_unknown_technique_returns_404(api_context):
    """An unknown or unassociated technique must return 404."""

    client, _ = api_context

    response = client.get(
        COOCCURRENCE_PATH,
        params={
            "technique_a": "T1078",
            "technique_b": "T9999",
        },
    )

    assert response.status_code == 404
    assert response.json() == {
        "detail": "Unknown or unassociated ATT&CK technique"
    }


def test_same_technique_returns_422(api_context):
    """Comparing a technique with itself must be rejected."""

    client, calls = api_context

    response = client.get(
        COOCCURRENCE_PATH,
        params={
            "technique_a": "T1078",
            "technique_b": "T1078",
        },
    )

    assert response.status_code == 422
    assert calls == []


@pytest.mark.parametrize(
    "params",
    [
        {"technique_a": "T1078"},
        {"technique_b": "T1110.003"},
        {
            "technique_a": "T1078",
            "technique_b": "INVALID ID",
        },
    ],
)
def test_invalid_cooccurrence_parameters_return_422(
    api_context,
    params,
):
    """Missing or malformed query parameters must be rejected."""

    client, calls = api_context

    response = client.get(
        COOCCURRENCE_PATH,
        params=params,
    )

    assert response.status_code == 422
    assert calls == []


@pytest.mark.parametrize(
    "mode",
    [
        "all",
        "exclude_parent_child",
        "different_families",
    ],
)
def test_top_cooccurrences_supports_hierarchy_modes(
    api_context,
    mode,
):
    """Each supported hierarchy mode must reach the service."""

    client, calls = api_context

    response = client.get(
        TOP_PATH,
        params={
            "limit": 3,
            "min_shared": 2,
            "hierarchy_mode": mode,
        },
    )

    assert response.status_code == 200
    assert len(response.json()) == 1

    assert calls == [
        ("top", 3, 2, mode)
    ]

    expected_hierarchy = (
        "parent_child"
        if mode == "all"
        else "different_families"
    )

    assert response.json()[0]["hierarchy"] == (
        expected_hierarchy
    )


def test_top_cooccurrences_uses_defaults(api_context):
    """The ranking endpoint must apply its documented defaults."""

    client, calls = api_context

    response = client.get(TOP_PATH)

    assert response.status_code == 200

    assert calls == [
        ("top", 10, 2, "different_families")
    ]


@pytest.mark.parametrize(
    "params",
    [
        {"limit": 0},
        {"min_shared": 0},
        {"hierarchy_mode": "invalid"},
        {"limit": "invalid"},
    ],
)
def test_invalid_ranking_parameters_return_422(
    api_context,
    params,
):
    """Invalid ranking parameters must not reach the service."""

    client, calls = api_context

    response = client.get(TOP_PATH, params=params)

    assert response.status_code == 422
    assert calls == []


@pytest.mark.parametrize(
    "path",
    [
        COOCCURRENCE_PATH,
        TOP_PATH,
    ],
)
def test_missing_database_returns_503(path):
    """Missing analytics data must produce a generic HTTP 503."""

    class UnavailableAnalyticsService:
        def get_technique_cooccurrence(self, *args, **kwargs):
            raise FileNotFoundError(
                "/internal/private/identity.db"
            )

        def get_top_cooccurrences(self, *args, **kwargs):
            raise FileNotFoundError(
                "/internal/private/identity.db"
            )

    app = create_app()

    app.dependency_overrides[get_analytics_service] = (
        lambda: UnavailableAnalyticsService()
    )

    try:
        with TestClient(app) as client:
            response = client.get(
                path,
                params=(
                    VALID_PARAMS
                    if path == COOCCURRENCE_PATH
                    else {}
                ),
            )
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 503
    assert response.json() == {
        "detail": "Analytics database unavailable"
    }
    assert "/internal/private/" not in response.text


@pytest.mark.parametrize(
    "path",
    [
        COOCCURRENCE_PATH,
        TOP_PATH,
    ],
)
def test_cooccurrence_endpoints_reject_post(
    api_context,
    path,
):
    """Read-only co-occurrence endpoints must reject POST."""

    client, _ = api_context

    response = client.post(path)

    assert response.status_code == 405


@pytest.mark.parametrize(
    ("path", "model", "is_list"),
    [
        (
            COOCCURRENCE_PATH,
            "TechniqueCooccurrenceResponse",
            False,
        ),
        (
            TOP_PATH,
            "TopCooccurrenceItem",
            True,
        ),
    ],
)
def test_cooccurrence_openapi_contract(
    api_context,
    path,
    model,
    is_list,
):
    """OpenAPI must document the expected response model."""

    client, _ = api_context

    response = client.get("/openapi.json")

    assert response.status_code == 200

    operation = response.json()["paths"][path]["get"]

    assert {"200", "422", "503"} <= set(
        operation["responses"]
    )

    if not is_list:
        assert "404" in operation["responses"]

    response_schema = operation["responses"]["200"][
        "content"
    ]["application/json"]["schema"]

    expected_ref = f"#/components/schemas/{model}"

    if is_list:
        assert response_schema["type"] == "array"
        assert response_schema["items"]["$ref"] == expected_ref
    else:
        assert response_schema["$ref"] == expected_ref


def test_cooccurrence_routes_preserve_actors_endpoint(
    api_context,
):
    """New technique routes must coexist with existing routes."""

    client, _ = api_context

    cooccurrence = client.get(
        COOCCURRENCE_PATH,
        params=VALID_PARAMS,
    )

    ranking = client.get(TOP_PATH)

    actors = client.get(
        "/api/v1/techniques/T1078/actors"
    )

    assert cooccurrence.status_code == 200
    assert ranking.status_code == 200
    assert actors.status_code == 200

    assert actors.json() == [
        {
            "actor_id": "G0016",
            "actor_name": "APT29",
        }
    ]
