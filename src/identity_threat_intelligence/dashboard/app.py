
"""Streamlit application entry point."""

import streamlit as st

from identity_threat_intelligence.dashboard.api_client import (
    APIClient,
    APIClientError,
)
from identity_threat_intelligence.dashboard.config import (
    load_dashboard_settings,
)
from identity_threat_intelligence.dashboard.views.actors import (
    normalize_actor_id,
    render_actor_comparison,
    render_actor_profile,
    render_similar_actor_pairs,
)
from identity_threat_intelligence.dashboard.views.overview import (
    render_analytical_context,
    render_category_distribution,
    render_overview,
    render_rankings,
)
from identity_threat_intelligence.dashboard.views.techniques import (
    normalize_technique_id,
    render_technique_cooccurrence,
    render_top_cooccurrences,
    render_technique_actors,
)
from identity_threat_intelligence.dashboard.views.categories import (
    render_category_explorer,
    render_category_technique_details,
    render_identity_category_distribution,
    render_category_methodology,
)


PAGE_TITLE = "Identity Threat Intelligence"

NAVIGATION_PAGES = (
    "Intelligence Overview",
    "Threat Actor Analysis",
    "Technique Correlation",
    "Identity Attack Categories",
)


def check_api_connection() -> tuple[bool, str]:
    """Check backend availability using the dashboard API client."""

    try:
        settings = load_dashboard_settings()

        with APIClient(settings) as client:
            response = client.health()

        if (
            isinstance(response, dict)
            and response.get("status") == "ok"
        ):
            return True, "Connected"

        return False, "Unexpected health response"

    except (APIClientError, ValueError):
        return False, "Unavailable"


def render_intelligence_overview() -> None:
    """Render the Intelligence Overview dashboard."""

    categories_available = True

    try:
        settings = load_dashboard_settings()

        # Reuse one HTTP client for both analytics requests.
        with APIClient(settings) as client:
            overview = client.get_overview()

            try:
                categories = client.get_category_distribution()

            except APIClientError:
                # The overview remains usable if category data fails.
                categories_available = False

    except APIClientError:
        st.error(
            "Unable to load Intelligence Overview data. "
            "Check the FastAPI backend connection."
        )
        return

    except ValueError:
        st.error(
            "Dashboard API configuration is invalid."
        )
        return

    # Key intelligence metrics.
    render_overview(overview)

    # ATT&CK technique and threat actor rankings.
    render_rankings(overview)

    # Identity attack category distribution.
    if categories_available:
        render_category_distribution(categories)

    else:
        st.warning(
            "Identity category distribution is currently "
            "unavailable."
        )

    # Analytical methodology, data source, and limitations.
    render_analytical_context(overview)


def render_threat_actor_analysis() -> None:
    """Render threat actor profiles, comparisons, and rankings."""

    if "actor_comparison_result" not in st.session_state:
        st.session_state["actor_comparison_result"] = None

    st.caption(
        "Explore identity-focused MITRE ATT&CK threat actors."
    )
    if "actor_profile_result" not in st.session_state:
        st.session_state["actor_profile_result"] = None

    if "similar_actor_pairs_result" not in st.session_state:
        st.session_state["similar_actor_pairs_result"] = None

    # ---------------------------------------------------------
    # SECTION 1 — THREAT ACTOR PROFILE
    # ---------------------------------------------------------

    st.subheader("Threat Actor Profile")

    with st.form("actor_profile_search"):
        actor_input = st.text_input(
            "ATT&CK Group ID",
            value="G0016",
            max_chars=20,
            help="Example: G0016",
        )

        submitted = st.form_submit_button(
            "Search Threat Actor"
        )

    if submitted:
        st.session_state["actor_profile_result"] = None

        try:
            actor_id = normalize_actor_id(actor_input)

        except ValueError:
            st.warning(
                "Enter a valid ATT&CK group ID, "
                "such as G0016."
            )

        else:
            try:
                settings = load_dashboard_settings()

                with APIClient(settings) as client:
                    profile = client.get_actor_profile(
                        actor_id
                    )

            except APIClientError as exc:
                if exc.status_code == 404:
                    st.warning(
                        "Threat actor not found in the dataset."
                    )
                else:
                    st.error(
                        "Unable to retrieve the threat actor profile."
                    )

            except ValueError:
                st.error(
                    "Dashboard API configuration is invalid."
                )

            else:
                st.session_state["actor_profile_result"] = profile

    if st.session_state["actor_profile_result"] is not None:
        render_actor_profile(
            st.session_state["actor_profile_result"]
        )

    # ---------------------------------------------------------
    # SECTION 2 — ACTOR SIMILARITY & SHARED TECHNIQUES
    # ---------------------------------------------------------

    st.divider()
    st.subheader("Compare Threat Actors")

    with st.form("actor_comparison"):
        actor_a_input = st.text_input(
            "First ATT&CK Group ID",
            value="G0016",
        )

        actor_b_input = st.text_input(
            "Second ATT&CK Group ID",
            value="G0007",
        )

        compare_submitted = st.form_submit_button(
            "Compare Actors"
        )


    if compare_submitted:
        st.session_state["actor_comparison_result"] = None

        try:
            actor_a = normalize_actor_id(actor_a_input)
            actor_b = normalize_actor_id(actor_b_input)

            if actor_a == actor_b:
                raise ValueError(
                    "Select two different ATT&CK groups."
                )

        except ValueError:
            st.warning(
                "Enter two different valid ATT&CK group IDs."
            )

        else:
            try:
                settings = load_dashboard_settings()

                with APIClient(settings) as client:
                    similarity = client.get_actor_similarity(
                        actor_a,
                        actor_b,
                    )

                    shared = client.get_shared_actor_techniques(
                        actor_a,
                        actor_b,
                    )

            except APIClientError as exc:
                if exc.status_code == 404:
                    st.warning(
                        "One or both threat actors were not found."
                    )
                else:
                    st.error(
                        "Unable to retrieve actor comparison data."
                    )

            except ValueError:
                st.error(
                    "Dashboard API configuration is invalid."
                )

            else:
                st.session_state["actor_comparison_result"] = {
                    "similarity": similarity,
                    "shared_techniques": shared,
                }

    comparison_result = st.session_state[
        "actor_comparison_result"
    ]

    if comparison_result is not None:
        render_actor_comparison(
            comparison_result["similarity"],
            comparison_result["shared_techniques"],
        )


    # ---------------------------------------------------------
    # SECTION 3 — SIMILAR ACTOR PAIRS
    # ---------------------------------------------------------

    st.divider()
    st.subheader("Similar Actor Pairs")

    with st.form("similar_actor_pairs"):
        pair_limit = st.number_input(
            "Maximum pairs",
            min_value=1,
            max_value=100,
            value=10,
            step=1,
        )

        min_shared = st.number_input(
            "Minimum shared techniques",
            min_value=1,
            max_value=100,
            value=2,
            step=1,
        )

        pairs_submitted = st.form_submit_button(
            "Find Similar Actor Pairs"
        )

    if pairs_submitted:
        st.session_state["similar_actor_pairs_result"] = None

        try:
            settings = load_dashboard_settings()

            with APIClient(settings) as client:
                pairs = client.get_similar_actor_pairs(
                    limit=int(pair_limit),
                    min_shared=int(min_shared),
                )

        except APIClientError:
            st.error(
                "Unable to retrieve similar actor pairs."
            )

        except ValueError:
            st.error(
                "Dashboard API configuration is invalid."
            )


        else:
            st.session_state["similar_actor_pairs_result"] = pairs

    pairs_result = st.session_state[
        "similar_actor_pairs_result"
    ]

    if pairs_result is not None:
        render_similar_actor_pairs(pairs_result)


def render_technique_correlation() -> None:
    """Render interactive ATT&CK technique correlation analysis."""

    st.caption(
        "Explore documented relationships between "
        "identity-related MITRE ATT&CK techniques."
    )

    if "technique_cooccurrence_result" not in st.session_state:
        st.session_state["technique_cooccurrence_result"] = None

    st.subheader("Technique Co-occurrence")

    with st.form("technique_cooccurrence_form"):
        technique_a_input = st.text_input(
            "First ATT&CK Technique ID",
            value="T1078",
            help="Example: T1078",
        )

        technique_b_input = st.text_input(
            "Second ATT&CK Technique ID",
            value="T1110",
            help="Example: T1110",
        )

        submitted = st.form_submit_button(
            "Analyze Co-occurrence"
        )

    if submitted:
        st.session_state["technique_cooccurrence_result"] = None

        try:
            technique_a = normalize_technique_id(
                technique_a_input
            )
            technique_b = normalize_technique_id(
                technique_b_input
            )

            if technique_a == technique_b:
                raise ValueError(
                    "Select two different ATT&CK techniques."
                )

        except ValueError:
            st.warning(
                "Enter two different valid ATT&CK technique IDs."
            )

        else:
            try:
                settings = load_dashboard_settings()

                with APIClient(settings) as client:
                    result = client.get_technique_cooccurrence(
                        technique_a,
                        technique_b,
                    )

            except APIClientError as exc:
                if exc.status_code == 404:
                    st.warning(
                        "One or both techniques were not found "
                        "or have no documented actor associations."
                    )
                else:
                    st.error(
                        "Unable to retrieve technique "
                        "co-occurrence data."
                    )

            except ValueError:
                st.error(
                    "Dashboard API configuration is invalid."
                )

            else:
                st.session_state[
                    "technique_cooccurrence_result"
                ] = result

    result = st.session_state["technique_cooccurrence_result"]

    if result is not None:
        render_technique_cooccurrence(result)


    # ---------------------------------------------------------
    # SECTION 2 — TOP CO-OCCURRING TECHNIQUE PAIRS
    # ---------------------------------------------------------

    st.divider()
    st.subheader("Top Co-occurring Technique Pairs")

    if "top_cooccurrences_result" not in st.session_state:
        st.session_state["top_cooccurrences_result"] = None

    hierarchy_options = {
        "Different Families": "different_families",
        "Exclude Parent-Child": "exclude_parent_child",
        "All Relationships": "all",
    }

    with st.form("top_cooccurrences_form"):
        pair_limit = st.number_input(
            "Maximum pairs",
            min_value=1,
            max_value=100,
            value=10,
            step=1,
        )

        min_shared = st.number_input(
            "Minimum shared actors",
            min_value=1,
            max_value=100,
            value=2,
            step=1,
        )

        hierarchy_label = st.selectbox(
            "Hierarchy mode",
            options=list(hierarchy_options),
            index=0,
        )

        ranking_submitted = st.form_submit_button(
            "Find Co-occurring Pairs"
        )

    if ranking_submitted:
        st.session_state["top_cooccurrences_result"] = None

        try:
            settings = load_dashboard_settings()

            with APIClient(settings) as client:
                pairs = client.get_top_technique_cooccurrences(
                    limit=int(pair_limit),
                    min_shared=int(min_shared),
                    hierarchy_mode=hierarchy_options[
                        hierarchy_label
                    ],
                )

        except APIClientError:
            st.error(
                "Unable to retrieve technique co-occurrence ranking."
            )

        except ValueError:
            st.error(
                "Dashboard API configuration is invalid."
            )

        else:
            st.session_state["top_cooccurrences_result"] = pairs

    ranking_result = st.session_state[
        "top_cooccurrences_result"
    ]

    if ranking_result is not None:
        render_top_cooccurrences(ranking_result)


    # ---------------------------------------------------------
    # SECTION 3 — TECHNIQUE ACTOR LOOKUP
    # ---------------------------------------------------------

    st.divider()
    st.subheader("Technique Actor Lookup")

    if "technique_actors_result" not in st.session_state:
        st.session_state["technique_actors_result"] = None

    with st.form("technique_actor_lookup_form"):
        lookup_input = st.text_input(
            "ATT&CK Technique ID",
            value="T1078",
            help="Example: T1078 or T1555.003",
        )

        lookup_submitted = st.form_submit_button(
            "Find Associated Actors"
        )

    if lookup_submitted:
        st.session_state["technique_actors_result"] = None

        try:
            technique_id = normalize_technique_id(
                lookup_input
            )

        except ValueError:
            st.warning(
                "Enter a valid ATT&CK technique ID."
            )

        else:
            try:
                settings = load_dashboard_settings()

                with APIClient(settings) as client:
                    actors = client.get_technique_actors(
                        technique_id
                    )

            except APIClientError as exc:
                if exc.status_code == 404:
                    st.warning(
                        "Technique not found in the selected dataset."
                    )
                else:
                    st.error(
                        "Unable to retrieve technique actor associations."
                    )

            except ValueError:
                st.error(
                    "Dashboard API configuration is invalid."
                )

            else:
                st.session_state["technique_actors_result"] = {
                    "technique_id": technique_id,
                    "actors": actors,
                }

    lookup_result = st.session_state["technique_actors_result"]

    if lookup_result is not None:
        render_technique_actors(
            lookup_result["technique_id"],
            lookup_result["actors"],
        )


def render_identity_attack_categories() -> None:
    """Render identity attack category analytics."""

    st.caption(
        "Explore the project-defined identity threat taxonomy "
        "and its MITRE ATT&CK technique coverage."
    )

    try:
        settings = load_dashboard_settings()

        with APIClient(settings) as client:
            report = client.get_identity_categories()

    except APIClientError:
        st.error(
            "Unable to load identity attack categories. "
            "Check the FastAPI backend connection."
        )
        return

    except ValueError:
        st.error(
            "Dashboard API configuration is invalid."
        )
        return


    render_identity_category_distribution(report)

    selected_category_id = render_category_explorer(report)

    if selected_category_id is None:
        return

    if "category_technique_details_result" not in st.session_state:
        st.session_state["category_technique_details_result"] = None

    selection_key = "category_technique_details_selection"

    if selection_key not in st.session_state:
        st.session_state[selection_key] = selected_category_id

    elif st.session_state[selection_key] != selected_category_id:
        # Invalidate previously loaded details when the category changes.
        st.session_state["category_technique_details_result"] = None
        st.session_state[selection_key] = selected_category_id

    details_submitted = st.button(
        "Load Detailed Technique Mappings",
        key="load_category_technique_details",
    )

    if details_submitted:
        st.session_state["category_technique_details_result"] = None

        try:
            with APIClient(settings) as client:
                details = client.get_category_techniques(
                    selected_category_id
                )

        except APIClientError as exc:
            if exc.status_code == 404:
                st.warning(
                    "The selected identity category was not found."
                )
            else:
                st.error(
                    "Unable to retrieve category technique mappings."
                )

        else:
            st.session_state["category_technique_details_result"] = details

    details_result = st.session_state[
        "category_technique_details_result"
    ]

    if (
        details_result is not None
        and isinstance(details_result, dict)
        and details_result.get("category_id") == selected_category_id
    ):
        render_category_technique_details(
            details_result,
            selected_category_id,
        )

    render_category_methodology(report)


def main() -> None:
    """Configure and render the Streamlit dashboard."""

    st.set_page_config(
        page_title=PAGE_TITLE,
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    st.title("Identity Threat Intelligence")
    st.caption(
        "MITRE ATT&CK • Identity Threat Analytics • "
        "Evidence-Driven Intelligence"
    )

    # ---------------------------------------------------------
    # SIDEBAR — NAVIGATION & BACKEND STATUS
    # ---------------------------------------------------------

    with st.sidebar:
        st.header("Navigation")

        selected_page = st.radio(
            "Select a dashboard",
            NAVIGATION_PAGES,
        )

        st.divider()
        st.subheader("Backend Status")

        connected, message = check_api_connection()

        if connected:
            st.success(f"API: {message}")
        else:
            st.error(f"API: {message}")

        st.caption("Identity Threat Intelligence — V1")

    # ---------------------------------------------------------
    # DASHBOARD PAGE ROUTING
    # ---------------------------------------------------------

    st.header(selected_page)

    if selected_page == "Intelligence Overview":
        render_intelligence_overview()

    elif selected_page == "Threat Actor Analysis":
        render_threat_actor_analysis()

    elif selected_page == "Technique Correlation":
        render_technique_correlation()

    elif selected_page == "Identity Attack Categories":
        render_identity_attack_categories()


if __name__ == "__main__":
    main()
