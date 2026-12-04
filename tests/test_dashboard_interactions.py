
"""Integration tests for Streamlit dashboard interactions."""

from streamlit.testing.v1 import AppTest

import pytest

from identity_threat_intelligence.dashboard import (
    app as dashboard_app,
)

import streamlit as st

from identity_threat_intelligence.dashboard.api_client import (
    APIClientError,
)

def test_actor_comparison_runs_only_on_submit_and_persists(
    monkeypatch,
):
    """Actor comparisons run on submit and persist across reruns."""

    api_calls = []
    render_calls = []

    similarity = {"test_result": "similarity"}
    shared = [{"technique_id": "T1078"}]

    class FakeAPIClient:
        def __init__(self, settings):
            self.settings = settings

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return False

        def get_actor_similarity(self, actor_a, actor_b):
            api_calls.append(("similarity", actor_a, actor_b))
            return similarity

        def get_shared_actor_techniques(self, actor_a, actor_b):
            api_calls.append(("shared", actor_a, actor_b))
            return shared

    def fake_render_actor_comparison(result, shared_result):
        render_calls.append((result, shared_result))

    monkeypatch.setattr(
        dashboard_app,
        "APIClient",
        FakeAPIClient,
    )
    monkeypatch.setattr(
        dashboard_app,
        "load_dashboard_settings",
        lambda: object(),
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_actor_comparison",
        fake_render_actor_comparison,
    )

    at = AppTest.from_string(
        "from identity_threat_intelligence.dashboard.app "
        "import render_threat_actor_analysis\n"
        "render_threat_actor_analysis()\n",
        default_timeout=10,
    ).run()

    # Initial rendering must not trigger the comparison API.
    assert not at.exception
    assert api_calls == []
    assert render_calls == []

    # The second form is Actor Comparison.
    assert len(at.form_submit_button) == 3

    at.form_submit_button[1].click().run()

    assert not at.exception
    assert api_calls == [
        ("similarity", "G0016", "G0007"),
        ("shared", "G0016", "G0007"),
    ]
    assert render_calls == [(similarity, shared)]

    # A subsequent rerun must preserve the rendered result
    # without issuing additional API requests.
    at.run()

    assert not at.exception
    assert api_calls == [
        ("similarity", "G0016", "G0007"),
        ("shared", "G0016", "G0007"),
    ]
    assert render_calls == [
        (similarity, shared),
        (similarity, shared),
    ]


def test_category_report_recovers_after_api_outage(monkeypatch):
    """The category page recovers when its API becomes available."""

    state = {"online": False}
    rendered = []

    class FakeAPIClient:
        def __init__(self, settings):
            self.settings = settings

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return False

        def get_identity_categories(self):
            if not state["online"]:
                raise APIClientError(
                    "Backend unavailable.",
                    status_code=503,
                )
            return {"test_report": True}

    monkeypatch.setattr(
        dashboard_app,
        "APIClient",
        FakeAPIClient,
    )
    monkeypatch.setattr(
        dashboard_app,
        "load_dashboard_settings",
        lambda: object(),
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_identity_category_distribution",
        lambda report: rendered.append("distribution"),
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_category_explorer",
        lambda report: None,
    )

    script = (
        "from identity_threat_intelligence.dashboard.app "
        "import render_identity_attack_categories\n"
        "render_identity_attack_categories()\n"
    )

    at = AppTest.from_string(
        script,
        default_timeout=10,
    ).run()

    assert not at.exception
    assert any(
        "Unable to load identity attack categories" in error.value
        for error in at.error
    )
    assert rendered == []

    # Simulate the API becoming available.
    state["online"] = True
    at.run()

    assert not at.exception
    assert not at.error
    assert rendered == ["distribution"]


def test_category_details_failure_retry_and_selection(
    monkeypatch,
):
    """Detail requests recover without showing another category's data."""

    state = {"online": False}
    requests = []
    rendered = []

    class FakeAPIClient:
        def __init__(self, settings):
            self.settings = settings

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return False

        def get_identity_categories(self):
            return {"test_report": True}

        def get_category_techniques(self, category_id):
            requests.append(category_id)

            if not state["online"]:
                raise APIClientError(
                    "Backend unavailable.",
                    status_code=503,
                )

            return {
                "category_id": category_id,
                "category_name": category_id,
                "technique_count": 0,
                "techniques": [],
            }

    def fake_category_explorer(report):
        return st.selectbox(
            "Identity Category",
            options=[
                "ACCOUNT_ABUSE",
                "IDENTITY_DISCOVERY",
            ],
            key="audit_category_selection",
        )

    def fake_render_details(response, category_id):
        rendered.append(category_id)

    monkeypatch.setattr(
        dashboard_app,
        "APIClient",
        FakeAPIClient,
    )
    monkeypatch.setattr(
        dashboard_app,
        "load_dashboard_settings",
        lambda: object(),
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_identity_category_distribution",
        lambda report: None,
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_category_explorer",
        fake_category_explorer,
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_category_technique_details",
        fake_render_details,
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_category_methodology",
        lambda report: None,
    )

    script = (
        "from identity_threat_intelligence.dashboard.app "
        "import render_identity_attack_categories\n"
        "render_identity_attack_categories()\n"
    )

    at = AppTest.from_string(
        script,
        default_timeout=10,
    ).run()

    # No detail request should occur on initial rendering.
    assert not at.exception
    assert requests == []

    # The first explicit request fails.
    at.button[0].click().run()

    assert not at.exception
    assert requests == ["ACCOUNT_ABUSE"]
    assert rendered == []
    assert (
        at.session_state["category_technique_details_result"]
        is None
    )
    assert any(
        "Unable to retrieve category technique mappings"
        in error.value
        for error in at.error
    )

    # Rerunning must not automatically retry the failed request.
    at.run()
    assert requests == ["ACCOUNT_ABUSE"]

    # Retry after recovering API connectivity.
    state["online"] = True
    at.button[0].click().run()

    assert not at.exception
    assert not at.error
    assert requests == [
        "ACCOUNT_ABUSE",
        "ACCOUNT_ABUSE",
    ]
    assert rendered == ["ACCOUNT_ABUSE"]

    # Changing selection must not render the previous details.
    at.selectbox[0].select("IDENTITY_DISCOVERY").run()

    assert not at.exception
    assert rendered == ["ACCOUNT_ABUSE"]

    # Explicitly load details for the newly selected category.
    at.button[0].click().run()

    assert not at.exception
    assert requests[-1] == "IDENTITY_DISCOVERY"
    assert rendered[-1] == "IDENTITY_DISCOVERY"
    assert (
        at.session_state[
            "category_technique_details_result"
        ]["category_id"]
        == "IDENTITY_DISCOVERY"
    )


def test_category_page_rejects_invalid_success_report(
    monkeypatch,
):
    """Malformed HTTP 200 category data must not crash the page."""

    class FakeAPIClient:
        def __init__(self, settings):
            self.settings = settings

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return False

        def get_identity_categories(self):
            return {
                "coverage": {},
                "categories": "invalid-list",
            }

    monkeypatch.setattr(
        dashboard_app,
        "APIClient",
        FakeAPIClient,
    )
    monkeypatch.setattr(
        dashboard_app,
        "load_dashboard_settings",
        lambda: object(),
    )

    script = (
        "from identity_threat_intelligence.dashboard.app "
        "import render_identity_attack_categories\n"
        "render_identity_attack_categories()\n"
    )

    at = AppTest.from_string(
        script,
        default_timeout=10,
    ).run()

    assert not at.exception

    messages = [error.value for error in at.error]

    assert any(
        "Unable to display identity category distribution"
        in message
        or "Unable to display the category explorer"
        in message
        for message in messages
    )


def test_category_details_reject_invalid_data_and_recover(
    monkeypatch,
):
    """Malformed technique details are rejected and retry succeeds."""

    state = {"valid_response": False}
    requests = []

    class FakeAPIClient:
        def __init__(self, settings):
            self.settings = settings

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return False

        def get_identity_categories(self):
            return {"test_report": True}

        def get_category_techniques(self, category_id):
            requests.append(category_id)

            response = {
                "category_id": category_id,
                "category_name": "Account Abuse",
                "technique_count": 1,
                "techniques": [],
            }

            if state["valid_response"]:
                response["techniques"] = [
                    {
                        "technique_id": "T1078",
                        "technique_name": "Valid Accounts",
                        "rationale": "Abuse of legitimate accounts.",
                    }
                ]

            return response

    monkeypatch.setattr(
        dashboard_app,
        "APIClient",
        FakeAPIClient,
    )
    monkeypatch.setattr(
        dashboard_app,
        "load_dashboard_settings",
        lambda: object(),
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_identity_category_distribution",
        lambda report: None,
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_category_explorer",
        lambda report: "ACCOUNT_ABUSE",
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_category_methodology",
        lambda report: None,
    )

    script = (
        "from identity_threat_intelligence.dashboard.app "
        "import render_identity_attack_categories\n"
        "render_identity_attack_categories()\n"
    )

    at = AppTest.from_string(
        script,
        default_timeout=10,
    ).run()

    # No details are requested on initial rendering.
    assert not at.exception
    assert requests == []

    # HTTP 200 with inconsistent technique_count.
    at.button[0].click().run()

    assert not at.exception
    assert requests == ["ACCOUNT_ABUSE"]
    assert any(
        "Unable to display category technique mappings"
        in error.value
        for error in at.error
    )

    # Rerunning must not silently issue another request.
    at.run()

    assert not at.exception
    assert requests == ["ACCOUNT_ABUSE"]

    # A new explicit request returns consistent data.
    state["valid_response"] = True
    at.button[0].click().run()

    assert not at.exception
    assert not at.error
    assert requests == [
        "ACCOUNT_ABUSE",
        "ACCOUNT_ABUSE",
    ]

    result = at.session_state[
        "category_technique_details_result"
    ]

    assert result["category_id"] == "ACCOUNT_ABUSE"
    assert result["technique_count"] == 1
    assert len(result["techniques"]) == 1


def test_actor_profile_rejects_invalid_backend_response(
    monkeypatch,
):
    """Malformed actor profile data must not crash the dashboard."""

    requests = []

    class FakeAPIClient:
        def __init__(self, settings):
            self.settings = settings

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return False

        def get_actor_profile(self, actor_id):
            requests.append(actor_id)

            # Simulate HTTP 200 with an invalid profile.
            return {
                "unexpected_field": "invalid-profile",
            }

    monkeypatch.setattr(
        dashboard_app,
        "APIClient",
        FakeAPIClient,
    )
    monkeypatch.setattr(
        dashboard_app,
        "load_dashboard_settings",
        lambda: object(),
    )

    script = (
        "from identity_threat_intelligence.dashboard.app "
        "import render_threat_actor_analysis\n"
        "render_threat_actor_analysis()\n"
    )

    at = AppTest.from_string(
        script,
        default_timeout=10,
    ).run()

    # No API requests before submitting the form.
    assert not at.exception
    assert requests == []

    # The first form is Threat Actor Profile.
    at.form_submit_button[0].click().run()

    assert requests == ["G0016"]
    assert not at.exception

    # Malformed data must produce user-visible feedback.
    assert at.error or at.warning

    # A rerun must not trigger the same API request.
    at.run()

    assert not at.exception
    assert requests == ["G0016"]


def test_technique_correlation_rejects_invalid_backend_response(
    monkeypatch,
):
    """Malformed co-occurrence data must not crash the dashboard."""

    requests = []

    class FakeAPIClient:
        def __init__(self, settings):
            self.settings = settings

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return False

        def get_technique_cooccurrence(
            self,
            technique_a,
            technique_b,
        ):
            requests.append((technique_a, technique_b))

            # Simulate HTTP 200 with an invalid report.
            return {
                "unexpected_field": "invalid-correlation",
            }

    monkeypatch.setattr(
        dashboard_app,
        "APIClient",
        FakeAPIClient,
    )
    monkeypatch.setattr(
        dashboard_app,
        "load_dashboard_settings",
        lambda: object(),
    )

    script = (
        "from identity_threat_intelligence.dashboard.app "
        "import render_technique_correlation\n"
        "render_technique_correlation()\n"
    )

    at = AppTest.from_string(
        script,
        default_timeout=10,
    ).run()

    assert not at.exception
    assert requests == []

    # The first form is Technique Co-occurrence.
    at.form_submit_button[0].click().run()

    assert not at.exception
    assert len(requests) == 1

    # Invalid data must not be presented as valid analytics.
    assert at.error or at.warning

    # No automatic repeat request on rerun.
    at.run()

    assert not at.exception
    assert len(requests) == 1


@pytest.mark.parametrize(
    "render_function",
    [
        "render_intelligence_overview",
        "render_identity_attack_categories",
    ],
)
def test_invalid_api_configuration_has_specific_error(
    monkeypatch,
    render_function,
):
    """Dashboard pages distinguish invalid settings from API failures."""

    def invalid_settings():
        raise ValueError("Invalid dashboard API URL.")

    monkeypatch.setattr(
        dashboard_app,
        "load_dashboard_settings",
        invalid_settings,
    )

    script = (
        "from identity_threat_intelligence.dashboard.app "
        f"import {render_function}\n"
        f"{render_function}()\n"
    )

    at = AppTest.from_string(
        script,
        default_timeout=10,
    ).run()

    assert not at.exception
    assert len(at.error) == 1
    assert at.error[0].value == (
        "Dashboard API configuration is invalid."
    )


def test_category_selection_invalidates_previous_details(
    monkeypatch,
):
    """Changing categories invalidates previously loaded details."""

    requests = []
    rendered = []

    class FakeAPIClient:
        def __init__(self, settings):
            self.settings = settings

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return False

        def get_identity_categories(self):
            return {"test_report": True}

        def get_category_techniques(self, category_id):
            requests.append(category_id)

            return {
                "category_id": category_id,
                "category_name": category_id,
                "technique_count": 0,
                "techniques": [],
            }

    def fake_category_explorer(report):
        return st.selectbox(
            "Identity Category",
            options=[
                "ACCOUNT_ABUSE",
                "IDENTITY_DISCOVERY",
            ],
            key="audit_selection_invalidation",
        )

    monkeypatch.setattr(
        dashboard_app,
        "APIClient",
        FakeAPIClient,
    )
    monkeypatch.setattr(
        dashboard_app,
        "load_dashboard_settings",
        lambda: object(),
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_identity_category_distribution",
        lambda report: None,
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_category_explorer",
        fake_category_explorer,
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_category_technique_details",
        lambda response, category_id: rendered.append(category_id),
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_category_methodology",
        lambda report: None,
    )

    script = (
        "from identity_threat_intelligence.dashboard.app "
        "import render_identity_attack_categories\n"
        "render_identity_attack_categories()\n"
    )

    at = AppTest.from_string(
        script,
        default_timeout=10,
    ).run()

    assert not at.exception
    assert requests == []

    # Load the first category.
    at.button[0].click().run()

    assert not at.exception
    assert requests == ["ACCOUNT_ABUSE"]
    assert rendered == ["ACCOUNT_ABUSE"]

    # Change to another category.
    at.selectbox[0].select("IDENTITY_DISCOVERY").run()

    assert not at.exception
    assert rendered == ["ACCOUNT_ABUSE"]

    # Return to the original category without requesting details.
    at.selectbox[0].select("ACCOUNT_ABUSE").run()

    assert not at.exception
    assert requests == ["ACCOUNT_ABUSE"]
    assert rendered == ["ACCOUNT_ABUSE"]

    assert (
        at.session_state["category_technique_details_result"]
        is None
    )

    # A new explicit request retrieves the details again.
    at.button[0].click().run()

    assert not at.exception
    assert requests == [
        "ACCOUNT_ABUSE",
        "ACCOUNT_ABUSE",
    ]
    assert rendered == [
        "ACCOUNT_ABUSE",
        "ACCOUNT_ABUSE",
    ]


def test_overview_reuses_single_api_client(monkeypatch):
    """Both overview requests use the same HTTP client instance."""

    events = []

    class FakeAPIClient:
        def __init__(self, settings):
            events.append("client_created")

        def __enter__(self):
            events.append("client_opened")
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            events.append("client_closed")
            return False

        def get_overview(self):
            events.append("get_overview")
            return {"test": "overview"}

        def get_category_distribution(self):
            events.append("get_category_distribution")
            return [{"test": "category"}]

    monkeypatch.setattr(
        dashboard_app,
        "APIClient",
        FakeAPIClient,
    )
    monkeypatch.setattr(
        dashboard_app,
        "load_dashboard_settings",
        lambda: object(),
    )

    monkeypatch.setattr(
        dashboard_app,
        "render_overview",
        lambda report: events.append("render_overview"),
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_rankings",
        lambda report: events.append("render_rankings"),
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_category_distribution",
        lambda report: events.append("render_categories"),
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_analytical_context",
        lambda report: events.append("render_context"),
    )

    script = (
        "from identity_threat_intelligence.dashboard.app "
        "import render_intelligence_overview\n"
        "render_intelligence_overview()\n"
    )

    at = AppTest.from_string(
        script,
        default_timeout=10,
    ).run()

    assert not at.exception
    assert not at.error

    assert events == [
        "client_created",
        "client_opened",
        "get_overview",
        "get_category_distribution",
        "client_closed",
        "render_overview",
        "render_rankings",
        "render_categories",
        "render_context",
    ]


def test_overview_survives_category_distribution_failure(
    monkeypatch,
):
    """Overview metrics remain available after a category API failure."""

    events = []

    class FakeAPIClient:
        def __init__(self, settings):
            events.append("client_created")

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            events.append("client_closed")
            return False

        def get_overview(self):
            return {"test": "overview"}

        def get_category_distribution(self):
            raise APIClientError(
                "Category distribution unavailable.",
                status_code=503,
            )

    monkeypatch.setattr(
        dashboard_app,
        "APIClient",
        FakeAPIClient,
    )
    monkeypatch.setattr(
        dashboard_app,
        "load_dashboard_settings",
        lambda: object(),
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_overview",
        lambda report: events.append("overview"),
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_rankings",
        lambda report: events.append("rankings"),
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_category_distribution",
        lambda report: events.append("categories"),
    )
    monkeypatch.setattr(
        dashboard_app,
        "render_analytical_context",
        lambda report: events.append("context"),
    )

    script = (
        "from identity_threat_intelligence.dashboard.app "
        "import render_intelligence_overview\n"
        "render_intelligence_overview()\n"
    )

    at = AppTest.from_string(
        script,
        default_timeout=10,
    ).run()

    assert not at.exception
    assert not at.error

    assert any(
        "Identity category distribution is currently unavailable"
        in warning.value
        for warning in at.warning
    )

    assert events == [
        "client_created",
        "client_closed",
        "overview",
        "rankings",
        "context",
    ]
