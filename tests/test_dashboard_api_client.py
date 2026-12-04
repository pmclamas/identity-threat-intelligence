
"""Tests for the dashboard HTTP API client."""

import httpx
import pytest

from identity_threat_intelligence.dashboard.api_client import (
    APIClient,
    APIClientError,
)
from identity_threat_intelligence.dashboard.config import (
    DashboardSettings,
)


@pytest.fixture
def settings():
    return DashboardSettings(
        api_base_url="http://127.0.0.1:8000"
    )


def test_health_request(settings):
    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/health"

        return httpx.Response(
            200,
            json={"status": "ok"},
        )

    transport = httpx.MockTransport(handler)

    with APIClient(settings, transport=transport) as client:
        result = client.health()

    assert result == {"status": "ok"}


def test_get_with_query_parameters(settings):
    def handler(request):
        assert request.url.path == (
            "/api/v1/analytics/top-techniques"
        )
        assert request.url.params["limit"] == "5"

        return httpx.Response(
            200,
            json=[{"technique_id": "T1078"}],
        )

    transport = httpx.MockTransport(handler)

    with APIClient(settings, transport=transport) as client:
        result = client.get(
            "/api/v1/analytics/top-techniques",
            params={"limit": 5},
        )

    assert result == [{"technique_id": "T1078"}]


def test_http_404_error(settings):
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            404,
            json={"detail": "Not found"},
        )
    )

    with APIClient(settings, transport=transport) as client:
        with pytest.raises(APIClientError) as exc_info:
            client.get("/api/v1/actors/G9999")

    assert exc_info.value.status_code == 404


def test_http_503_error(settings):
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            503,
            json={"detail": "Analytics database unavailable"},
        )
    )

    with APIClient(settings, transport=transport) as client:
        with pytest.raises(APIClientError) as exc_info:
            client.get("/api/v1/analytics/overview")

    assert exc_info.value.status_code == 503


def test_http_500_hides_response_details(settings):
    private_marker = "PRIVATE_INTERNAL_EXCEPTION_MARKER"

    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            500,
            text=private_marker,
        )
    )

    with APIClient(settings, transport=transport) as client:
        with pytest.raises(APIClientError) as exc_info:
            client.get("/api/v1/analytics/overview")

    assert exc_info.value.status_code == 500
    assert private_marker not in str(exc_info.value)


def test_connection_error(settings):
    def handler(request):
        raise httpx.ConnectError(
            "Connection refused",
            request=request,
        )

    transport = httpx.MockTransport(handler)

    with APIClient(settings, transport=transport) as client:
        with pytest.raises(
            APIClientError,
            match="Unable to communicate",
        ):
            client.health()


def test_timeout_error(settings):
    def handler(request):
        raise httpx.ReadTimeout(
            "Timed out",
            request=request,
        )

    transport = httpx.MockTransport(handler)

    with APIClient(settings, transport=transport) as client:
        with pytest.raises(
            APIClientError,
            match="timed out",
        ):
            client.health()


def test_invalid_json_response(settings):
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            text="not-json",
        )
    )

    with APIClient(settings, transport=transport) as client:
        with pytest.raises(
            APIClientError,
            match="invalid JSON",
        ):
            client.health()


def test_get_overview(settings):
    """The overview method requests the correct endpoint."""

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v1/analytics/overview"

        return httpx.Response(
            200,
            json={"metrics": {"total_techniques": 29}},
        )

    transport = httpx.MockTransport(handler)

    with APIClient(settings, transport=transport) as client:
        result = client.get_overview()

    assert result["metrics"]["total_techniques"] == 29


def test_get_top_techniques(settings):
    """The techniques method forwards the requested limit."""

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v1/analytics/top-techniques"
        assert request.url.params["limit"] == "5"

        return httpx.Response(
            200,
            json=[
                {
                    "attack_id": "T1078",
                    "name": "Valid Accounts",
                    "actor_count": 47,
                }
            ],
        )

    transport = httpx.MockTransport(handler)

    with APIClient(settings, transport=transport) as client:
        result = client.get_top_techniques(limit=5)

    assert len(result) == 1
    assert result[0]["attack_id"] == "T1078"


def test_get_top_actors(settings):
    """The actors method forwards the requested limit."""

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v1/analytics/top-actors"
        assert request.url.params["limit"] == "5"

        return httpx.Response(
            200,
            json=[
                {
                    "attack_id": "G0016",
                    "name": "APT29",
                    "technique_count": 11,
                }
            ],
        )

    transport = httpx.MockTransport(handler)

    with APIClient(settings, transport=transport) as client:
        result = client.get_top_actors(limit=5)

    assert len(result) == 1
    assert result[0]["attack_id"] == "G0016"


def test_get_category_distribution(settings):
    """The category method requests the correct endpoint."""

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == (
            "/api/v1/analytics/category-distribution"
        )

        return httpx.Response(
            200,
            json=[
                {
                    "category_id": "ACCOUNT_ABUSE",
                    "category_name": "Account Abuse",
                    "technique_count": 9,
                    "actor_count": 67,
                }
            ],
        )

    transport = httpx.MockTransport(handler)

    with APIClient(settings, transport=transport) as client:
        result = client.get_category_distribution()

    assert len(result) == 1
    assert result[0]["category_id"] == "ACCOUNT_ABUSE"


def test_get_actor_profile(settings):
    """The profile method requests the correct actor."""

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v1/actors/G0016"

        return httpx.Response(
            200,
            json={
                "attack_id": "G0016",
                "name": "APT29",
                "technique_count": 11,
            },
        )

    with APIClient(
        settings,
        transport=httpx.MockTransport(handler),
    ) as client:
        result = client.get_actor_profile("G0016")

    assert result["attack_id"] == "G0016"
    assert result["technique_count"] == 11


def test_get_actor_similarity(settings):
    """The similarity method forwards both actor identifiers."""

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v1/actors/similarity"
        assert request.url.params["actor_a"] == "G0016"
        assert request.url.params["actor_b"] == "G0007"

        return httpx.Response(
            200,
            json={
                "actor_a": "G0016",
                "actor_b": "G0007",
                "shared_techniques_count": 6,
                "similarity_score": 0.4286,
            },
        )

    with APIClient(
        settings,
        transport=httpx.MockTransport(handler),
    ) as client:
        result = client.get_actor_similarity(
            "G0016",
            "G0007",
        )

    assert result["shared_techniques_count"] == 6
    assert result["similarity_score"] == 0.4286


def test_get_shared_actor_techniques(settings):
    """The shared-techniques method forwards both actor IDs."""

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v1/actors/shared-techniques"
        assert request.url.params["actor_a"] == "G0016"
        assert request.url.params["actor_b"] == "G0007"

        return httpx.Response(
            200,
            json=[
                {
                    "technique_id": "T1078",
                    "technique_name": "Valid Accounts",
                }
            ],
        )

    with APIClient(
        settings,
        transport=httpx.MockTransport(handler),
    ) as client:
        result = client.get_shared_actor_techniques(
            "G0016",
            "G0007",
        )

    assert len(result) == 1
    assert result[0]["technique_id"] == "T1078"


def test_get_similar_actor_pairs(settings):
    """The similar-pairs method forwards ranking parameters."""

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v1/actors/similar-pairs"
        assert request.url.params["limit"] == "3"
        assert request.url.params["min_shared"] == "2"

        return httpx.Response(
            200,
            json=[
                {
                    "actor_a": "G0038",
                    "actor_b": "G0069",
                    "shared_techniques_count": 2,
                    "shared_techniques": ["T1555", "T1555.003"],
                    "similarity_score": 1.0,
                }
            ],
        )

    with APIClient(
        settings,
        transport=httpx.MockTransport(handler),
    ) as client:
        result = client.get_similar_actor_pairs(
            limit=3,
            min_shared=2,
        )

    assert len(result) == 1
    assert result[0]["actor_a"] == "G0038"
    assert result[0]["actor_b"] == "G0069"


def test_get_technique_cooccurrence(settings):
    """The client forwards both ATT&CK technique identifiers."""

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v1/techniques/cooccurrence"
        assert request.url.params["technique_a"] == "T1078"
        assert request.url.params["technique_b"] == "T1110"

        return httpx.Response(
            200,
            json={
                "technique_a": "T1078",
                "technique_b": "T1110",
                "actors_technique_a": 47,
                "actors_technique_b": 16,
                "shared_actor_count": 9,
                "shared_actors": ["G0007"],
                "support": 0.1011,
                "jaccard_similarity": 0.1667,
            },
        )

    with APIClient(
        settings,
        transport=httpx.MockTransport(handler),
    ) as client:
        result = client.get_technique_cooccurrence(
            "T1078",
            "T1110",
        )

    assert result["technique_a"] == "T1078"
    assert result["technique_b"] == "T1110"
    assert result["shared_actor_count"] == 9
    assert result["jaccard_similarity"] == 0.1667


def test_get_top_technique_cooccurrences(settings):
    """The client forwards ranking filters correctly."""

    def handler(request):
        assert request.method == "GET"
        assert (
            request.url.path
            == "/api/v1/techniques/top-cooccurrences"
        )
        assert request.url.params["limit"] == "3"
        assert request.url.params["min_shared"] == "2"
        assert (
            request.url.params["hierarchy_mode"]
            == "different_families"
        )

        return httpx.Response(
            200,
            json=[
                {
                    "technique_a": "T1078",
                    "technique_b": "T1110",
                    "hierarchy": "different_families",
                    "shared_actor_count": 9,
                    "shared_actors": ["G0007"],
                    "support": 0.1011,
                    "jaccard_similarity": 0.1667,
                }
            ],
        )

    with APIClient(
        settings,
        transport=httpx.MockTransport(handler),
    ) as client:
        result = client.get_top_technique_cooccurrences(
            limit=3,
            min_shared=2,
            hierarchy_mode="different_families",
        )

    assert len(result) == 1
    assert result[0]["technique_a"] == "T1078"
    assert result[0]["hierarchy"] == "different_families"


def test_top_cooccurrences_default_parameters(settings):
    """The client uses the documented ranking defaults."""

    def handler(request):
        assert request.url.params["limit"] == "10"
        assert request.url.params["min_shared"] == "2"
        assert (
            request.url.params["hierarchy_mode"]
            == "different_families"
        )

        return httpx.Response(200, json=[])

    with APIClient(
        settings,
        transport=httpx.MockTransport(handler),
    ) as client:
        result = client.get_top_technique_cooccurrences()

    assert result == []


def test_get_technique_actors(settings):
    """The client requests actors for the selected technique."""

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v1/techniques/T1078/actors"

        return httpx.Response(
            200,
            json=[
                {
                    "actor_id": "G0026",
                    "actor_name": "APT18",
                }
            ],
        )

    with APIClient(
        settings,
        transport=httpx.MockTransport(handler),
    ) as client:
        result = client.get_technique_actors("T1078")

    assert len(result) == 1
    assert result[0]["actor_id"] == "G0026"
    assert result[0]["actor_name"] == "APT18"


def test_get_identity_categories(settings):
    """The client requests the identity categories report."""

    expected = {
        "analysis": "Identity Attack Categories",
        "taxonomy": "Project-defined identity threat taxonomy",
        "coverage": {
            "total_techniques": 29,
            "classified_techniques": 29,
            "total_mappings": 35,
            "missing_techniques": [],
            "unknown_techniques": [],
            "valid": True,
        },
        "categories": [
            {
                "category_id": "ACCOUNT_ABUSE",
                "category_name": "Account Abuse",
                "technique_count": 9,
                "actor_count": 67,
            }
        ],
        "limitations": [
            "Categories are project-defined, not official ATT&CK labels."
        ],
    }

    def handler(request):
        assert request.method == "GET"
        assert (
            request.url.path
            == "/api/v1/analytics/identity-categories"
        )
        assert not request.url.params

        return httpx.Response(200, json=expected)

    with APIClient(
        settings,
        transport=httpx.MockTransport(handler),
    ) as client:
        result = client.get_identity_categories()

    assert result == expected
    assert result["coverage"]["valid"] is True


def test_get_identity_categories_backend_unavailable(settings):
    """The client handles backend unavailability."""

    def handler(request):
        return httpx.Response(
            503,
            json={"detail": "Analytics service unavailable."},
        )

    with APIClient(
        settings,
        transport=httpx.MockTransport(handler),
    ) as client:
        with pytest.raises(APIClientError) as exc_info:
            client.get_identity_categories()

    assert exc_info.value.status_code == 503


def test_get_category_techniques(settings):
    """The client retrieves detailed mappings for a category."""

    expected = {
        "category_id": "ACCOUNT_ABUSE",
        "category_name": "Account Abuse",
        "technique_count": 1,
        "techniques": [
            {
                "technique_id": "T1078",
                "technique_name": "Valid Accounts",
                "rationale": "Abuse of legitimate accounts.",
            }
        ],
    }

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == (
            "/api/v1/analytics/"
            "identity-categories/ACCOUNT_ABUSE/techniques"
        )

        return httpx.Response(200, json=expected)

    with APIClient(
        settings,
        transport=httpx.MockTransport(handler),
    ) as client:
        result = client.get_category_techniques(
            "ACCOUNT_ABUSE"
        )

    assert result == expected
    assert result["techniques"][0]["technique_id"] == "T1078"


def test_get_category_techniques_empty_category(settings):
    """A category without mappings returns an empty list."""

    expected = {
        "category_id": "IDENTITY_DISCOVERY",
        "category_name": "Identity Discovery",
        "technique_count": 0,
        "techniques": [],
    }

    def handler(request):
        assert request.url.path == (
            "/api/v1/analytics/"
            "identity-categories/IDENTITY_DISCOVERY/techniques"
        )

        return httpx.Response(200, json=expected)

    with APIClient(
        settings,
        transport=httpx.MockTransport(handler),
    ) as client:
        result = client.get_category_techniques(
            "IDENTITY_DISCOVERY"
        )

    assert result["technique_count"] == 0
    assert result["techniques"] == []


def test_get_category_techniques_not_found(settings):
    """The client propagates HTTP 404 for unknown categories."""

    def handler(request):
        return httpx.Response(
            404,
            json={"detail": "Identity category not found."},
        )

    with APIClient(
        settings,
        transport=httpx.MockTransport(handler),
    ) as client:
        with pytest.raises(APIClientError) as exc_info:
            client.get_category_techniques(
                "UNKNOWN_CATEGORY"
            )

    assert exc_info.value.status_code == 404


def test_get_category_techniques_unavailable(settings):
    """The client propagates backend unavailability."""

    def handler(request):
        return httpx.Response(
            503,
            json={"detail": "Data source unavailable."},
        )

    with APIClient(
        settings,
        transport=httpx.MockTransport(handler),
    ) as client:
        with pytest.raises(APIClientError) as exc_info:
            client.get_category_techniques(
                "ACCOUNT_ABUSE"
            )

    assert exc_info.value.status_code == 503
