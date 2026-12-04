
"""Intelligence Overview dashboard components."""

from typing import Any

import streamlit as st

import altair as alt


KPI_DEFINITIONS = (
    ("Identity Techniques", "total_techniques", "integer"),
    ("Threat Actors", "total_threat_actors", "integer"),
    ("ATT&CK Relationships", "total_relationships", "integer"),
    ("Technique Coverage", "technique_coverage_percent", "percent"),
    ("Actor Coverage", "actor_coverage_percent", "percent"),
    (
        "Avg. Techniques / Actor",
        "average_techniques_per_actor",
        "decimal",
    ),
)


def format_kpi_value(value: int | float, kind: str) -> str:
    """Format an analytical metric for dashboard presentation."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("Invalid KPI value.")

    if kind == "integer":
        return f"{value:,}"

    if kind == "percent":
        return f"{value:.1f}%"

    if kind == "decimal":
        return f"{value:.2f}"

    raise ValueError("Unsupported KPI format.")


def build_kpi_items(
    metrics: dict[str, Any],
) -> list[tuple[str, str]]:
    """Build presentation-ready KPI labels and values."""

    items = []

    for label, field, kind in KPI_DEFINITIONS:
        if field not in metrics:
            raise ValueError(f"Missing KPI field: {field}")

        formatted_value = format_kpi_value(metrics[field], kind)
        items.append((label, formatted_value))

    return items


def build_ranking_chart_data(
    items: list[dict[str, Any]],
    *,
    count_field: str,
) -> list[dict[str, Any]]:
    """Prepare ATT&CK ranking data for Streamlit charts."""

    if count_field not in {"actor_count", "technique_count"}:
        raise ValueError("Unsupported ranking metric.")

    if not isinstance(items, list):
        raise ValueError("Invalid ranking data.")

    chart_data = []

    for item in items:
        if not isinstance(item, dict):
            raise ValueError("Invalid ranking item.")

        attack_id = item.get("attack_id")
        name = item.get("name")
        count = item.get(count_field)

        if (
            not isinstance(attack_id, str)
            or not attack_id.strip()
            or not isinstance(name, str)
            or not name.strip()
            or isinstance(count, bool)
            or not isinstance(count, int)
            or count < 0
        ):
            raise ValueError("Invalid ranking item.")

        chart_data.append(
            {
                "label": f"{attack_id} — {name}",
                "count": count,
            }
        )

    return chart_data


CATEGORY_METRICS = {
    "Techniques": "technique_count",
    "Threat Actors": "actor_count",
}


def build_category_chart_data(
    categories: list[dict[str, Any]],
    *,
    metric: str,
) -> list[dict[str, Any]]:
    """Prepare identity category counts for visualization."""

    if metric not in CATEGORY_METRICS.values():
        raise ValueError("Unsupported category metric.")

    if not isinstance(categories, list):
        raise ValueError("Invalid category data.")

    chart_data = []

    for category in categories:
        if not isinstance(category, dict):
            raise ValueError("Invalid category item.")

        category_id = category.get("category_id")
        category_name = category.get("category_name")
        count = category.get(metric)

        if (
            not isinstance(category_id, str)
            or not category_id.strip()
            or not isinstance(category_name, str)
            or not category_name.strip()
            or isinstance(count, bool)
            or not isinstance(count, int)
            or count < 0
        ):
            raise ValueError("Invalid category item.")

        chart_data.append(
            {
                "label": category_name,
                "count": count,
            }
        )

    return chart_data


def build_analytical_context(
    overview: dict[str, Any],
) -> dict[str, Any]:
    """Validate and prepare analytical context for presentation."""

    if not isinstance(overview, dict):
        raise ValueError("Invalid analytical context.")

    data_source = overview.get("data_source")
    methodology = overview.get("methodology")
    limitations = overview.get("limitations")

    if (
        not isinstance(data_source, str)
        or not data_source.strip()
        or not isinstance(methodology, dict)
        or not isinstance(limitations, list)
    ):
        raise ValueError("Invalid analytical context.")

    technique_ranking = methodology.get("technique_ranking")
    actor_ranking = methodology.get("actor_ranking")

    if (
        not isinstance(technique_ranking, str)
        or not technique_ranking.strip()
        or not isinstance(actor_ranking, str)
        or not actor_ranking.strip()
    ):
        raise ValueError("Invalid analytical context.")

    if any(
        not isinstance(item, str) or not item.strip()
        for item in limitations
    ):
        raise ValueError("Invalid analytical context.")

    return {
        "data_source": data_source,
        "technique_ranking": technique_ranking,
        "actor_ranking": actor_ranking,
        "limitations": limitations.copy(),
    }


def render_overview(
    overview: dict[str, Any],
) -> None:
    """Render the Intelligence Overview KPI section."""

    st.subheader("Key Intelligence Metrics")

    metrics = overview.get("metrics")

    if not isinstance(metrics, dict):
        st.error("Overview metrics are unavailable.")
        return

    try:
        items = build_kpi_items(metrics)
    except ValueError:
        st.error("Unable to display overview metrics.")
        return

    first_row = st.columns(3)

    for column, (label, value) in zip(
        first_row,
        items[:3],
        strict=True,
    ):
        with column:
            st.metric(label, value)

    second_row = st.columns(3)

    for column, (label, value) in zip(
        second_row,
        items[3:],
        strict=True,
    ):
        with column:
            st.metric(label, value)


def render_rankings(
    overview: dict[str, Any],
) -> None:
    """Render the top ATT&CK techniques and threat actor rankings."""

    st.divider()
    st.subheader("ATT&CK Intelligence Rankings")

    techniques = overview.get("top_techniques")
    actors = overview.get("top_threat_actors")

    try:
        technique_data = build_ranking_chart_data(
            techniques,
            count_field="actor_count",
        )

        actor_data = build_ranking_chart_data(
            actors,
            count_field="technique_count",
        )

    except ValueError:
        st.error("Unable to display ATT&CK rankings.")
        return

    technique_column, actor_column = st.columns(2)

    with technique_column:
        st.markdown("#### Top Identity Techniques")
        st.caption("Number of associated threat actors")

        if technique_data:
            st.bar_chart(
                technique_data,
                x="label",
                y="count",
                horizontal=True,
                sort=False,
                x_label="ATT&CK technique",
                y_label="Threat actors",
            )
        else:
            st.info("No technique ranking data available.")

    with actor_column:
        st.markdown("#### Top Threat Actors")
        st.caption("Number of associated identity techniques")

        if actor_data:
            st.bar_chart(
                actor_data,
                x="label",
                y="count",
                horizontal=True,
                sort=False,
                x_label="Threat actor",
                y_label="Identity techniques",
            )
        else:
            st.info("No threat actor ranking data available.")


def render_category_distribution(
    categories: list[dict[str, Any]],
) -> None:
    """Render the identity attack category distribution."""

    st.divider()
    st.subheader("Identity Attack Category Distribution")

    st.caption(
        "Explore the distribution of MITRE ATT&CK techniques "
        "and threat actors across identity attack categories."
    )

    selected_metric = st.selectbox(
        "Distribution metric",
        options=list(CATEGORY_METRICS),
        key="overview_category_metric",
    )

    metric_field = CATEGORY_METRICS[selected_metric]

    try:
        chart_data = build_category_chart_data(
            categories,
            metric=metric_field,
        )
    except ValueError:
        st.error("Unable to display category distribution.")
        return

    if not chart_data:
        st.info("No identity category data available.")
        return

    chart = (
    alt.Chart(alt.Data(values=chart_data))
    .mark_bar()
    .encode(
        x=alt.X(
            "count:Q",
            title=selected_metric,
        ),
        y=alt.Y(
            "label:N",
            title="Identity attack category",
            sort=None,
        ),
        tooltip=[
            alt.Tooltip("label:N", title="Category"),
            alt.Tooltip("count:Q", title=selected_metric),
        ],
    )
)

    st.altair_chart(chart, width="stretch")

    st.caption(
        "Categories may overlap. Counts across categories "
        "must not be interpreted as unique entity totals."
    )


def render_analytical_context(
    overview: dict[str, Any],
) -> None:
    """Render analytical methodology, data source, and limitations."""

    st.divider()
    st.subheader("Analytical Context")

    try:
        context = build_analytical_context(overview)

    except ValueError:
        st.warning(
            "Analytical methodology and limitations "
            "are currently unavailable."
        )
        return

    st.caption(f"Data source: {context['data_source']}")

    with st.expander(
        "Methodology & Analytical Limitations",
        expanded=False,
    ):
        st.markdown("#### Technique Ranking")
        st.write(context["technique_ranking"])

        st.markdown("#### Threat Actor Ranking")
        st.write(context["actor_ranking"])

        st.markdown("#### Analytical Limitations")

        if context["limitations"]:
            for limitation in context["limitations"]:
                st.write(f"• {limitation}")
        else:
            st.info("No analytical limitations were provided.")
