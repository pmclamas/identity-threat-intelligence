
"""Identity Attack Categories dashboard components."""

from typing import Any

import streamlit as st

import re

from identity_threat_intelligence.dashboard.views.overview import (
    render_category_distribution,
)


def build_category_summary(
    report: dict[str, Any],
) -> dict[str, Any]:
    """Validate and prepare identity category coverage metrics."""

    if not isinstance(report, dict):
        raise ValueError("Invalid identity categories report.")

    coverage = report.get("coverage")
    categories = report.get("categories")

    if not isinstance(coverage, dict) or not isinstance(categories, list):
        raise ValueError("Invalid identity categories report.")

    count_fields = (
        "total_techniques",
        "classified_techniques",
        "total_mappings",
    )

    for field in count_fields:
        value = coverage.get(field)

        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < 0
        ):
            raise ValueError("Invalid category coverage data.")

    missing = coverage.get("missing_techniques")
    unknown = coverage.get("unknown_techniques")
    valid = coverage.get("valid")

    if (
        not isinstance(missing, list)
        or not isinstance(unknown, list)
        or any(not isinstance(item, str) for item in missing + unknown)
        or not isinstance(valid, bool)
    ):
        raise ValueError("Invalid category coverage data.")

    total = coverage["total_techniques"]
    classified = coverage["classified_techniques"]
    mappings = coverage["total_mappings"]

    if classified > total or mappings < classified:
        raise ValueError("Inconsistent category coverage data.")

    seen_categories = set()
    category_mapping_count = 0

    for category in categories:
        if not isinstance(category, dict):
            raise ValueError("Invalid category distribution data.")

        category_id = category.get("category_id")
        category_name = category.get("category_name")
        technique_count = category.get("technique_count")
        actor_count = category.get("actor_count")

        if (
            not isinstance(category_id, str)
            or not category_id.strip()
            or not isinstance(category_name, str)
            or not category_name.strip()
            or isinstance(technique_count, bool)
            or not isinstance(technique_count, int)
            or technique_count < 0
            or isinstance(actor_count, bool)
            or not isinstance(actor_count, int)
            or actor_count < 0
        ):
            raise ValueError("Invalid category distribution data.")

        if category_id in seen_categories:
            raise ValueError("Duplicate identity category.")

        seen_categories.add(category_id)
        category_mapping_count += technique_count

    if category_mapping_count != mappings:
        raise ValueError("Inconsistent category mapping count.")

    return {
        "total_categories": len(categories),
        "total_techniques": total,
        "classified_techniques": classified,
        "total_mappings": mappings,
        "categories_without_techniques": sum(
            category["technique_count"] == 0
            for category in categories
        ),
        "coverage_valid": valid,
    }


def build_category_detail(
    report: dict[str, Any],
    category_id: str,
) -> dict[str, Any]:
    """Prepare aggregate metrics for a selected identity category."""

    # Reuse the existing report validation.
    build_category_summary(report)

    if not isinstance(category_id, str) or not category_id.strip():
        raise ValueError("Invalid identity category ID.")

    for category in report["categories"]:
        if category["category_id"] == category_id:
            return {
                "category_id": category["category_id"],
                "category_name": category["category_name"],
                "technique_count": category["technique_count"],
                "actor_count": category["actor_count"],
            }

    raise ValueError("Identity category not found.")


CATEGORY_ID_REGEX = re.compile(r"^[A-Z][A-Z0-9_]*$")
TECHNIQUE_ID_REGEX = re.compile(r"^T[0-9]{4}(?:\.[0-9]{3})?$")


def build_category_technique_details(
    response: dict[str, Any],
    expected_category_id: str,
) -> dict[str, Any]:
    """Validate detailed technique mappings for a selected category."""

    if not isinstance(response, dict):
        raise ValueError("Invalid category technique details.")

    category_id = response.get("category_id")
    category_name = response.get("category_name")
    technique_count = response.get("technique_count")
    techniques = response.get("techniques")

    if (
        not isinstance(category_id, str)
        or not CATEGORY_ID_REGEX.fullmatch(category_id)
        or not isinstance(category_name, str)
        or not category_name.strip()
        or isinstance(technique_count, bool)
        or not isinstance(technique_count, int)
        or technique_count < 0
        or not isinstance(techniques, list)
    ):
        raise ValueError("Invalid category technique details.")

    if category_id != expected_category_id:
        raise ValueError("Unexpected category technique response.")

    if technique_count != len(techniques):
        raise ValueError("Inconsistent category technique count.")

    rows = []
    seen_ids = set()

    for technique in techniques:
        if not isinstance(technique, dict):
            raise ValueError("Invalid category technique item.")

        technique_id = technique.get("technique_id")
        technique_name = technique.get("technique_name")
        rationale = technique.get("rationale")

        if (
            not isinstance(technique_id, str)
            or not TECHNIQUE_ID_REGEX.fullmatch(technique_id)
            or not isinstance(technique_name, str)
            or not technique_name.strip()
            or not isinstance(rationale, str)
            or not rationale.strip()
        ):
            raise ValueError("Invalid category technique item.")

        if technique_id in seen_ids:
            raise ValueError("Duplicate category technique.")

        seen_ids.add(technique_id)

        rows.append(
            {
                "ATT&CK ID": technique_id,
                "Technique": technique_name,
                "Rationale": rationale,
            }
        )

    return {
        "category_id": category_id,
        "category_name": category_name,
        "technique_count": technique_count,
        "rows": rows,
    }


def build_category_methodology(
    report: dict[str, Any],
) -> dict[str, Any]:
    """Validate methodology and limitations from the category report."""

    # Reuse the existing taxonomy coverage validation.
    summary = build_category_summary(report)

    analysis = report.get("analysis")
    taxonomy = report.get("taxonomy")
    limitations = report.get("limitations")

    if (
        not isinstance(analysis, str)
        or not analysis.strip()
        or not isinstance(taxonomy, str)
        or not taxonomy.strip()
        or not isinstance(limitations, list)
        or not limitations
        or any(
            not isinstance(item, str) or not item.strip()
            for item in limitations
        )
    ):
        raise ValueError("Invalid category methodology report.")

    return {
        "analysis": analysis,
        "taxonomy": taxonomy,
        "total_techniques": summary["total_techniques"],
        "classified_techniques": summary["classified_techniques"],
        "total_mappings": summary["total_mappings"],
        "coverage_valid": summary["coverage_valid"],
        "limitations": list(limitations),
    }


def render_identity_category_distribution(
    report: dict[str, Any],
) -> None:
    """Render category coverage metrics and distribution charts."""

    try:
        summary = build_category_summary(report)
    except ValueError:
        st.error("Unable to display identity category distribution.")
        return

    st.subheader("Taxonomy Coverage")

    columns = st.columns(4)

    values = (
        ("Identity Categories", summary["total_categories"]),
        ("Selected Techniques", summary["total_techniques"]),
        ("Classified Techniques", summary["classified_techniques"]),
        ("Category Mappings", summary["total_mappings"]),
    )

    for column, (label, value) in zip(
        columns,
        values,
        strict=True,
    ):
        with column:
            st.metric(label, value)

    if summary["coverage_valid"]:
        st.success("Category coverage validation passed.")
    else:
        st.warning("Category coverage requires review.")


    if summary["categories_without_techniques"]:
        st.info(
            "Categories without mapped techniques "
            "in the current selection: "
            f"{summary['categories_without_techniques']} "
            f"of {summary['total_categories']}."
        )


    st.divider()

    render_category_distribution(report["categories"])


def render_category_explorer(
    report: dict[str, Any],
) -> str | None:
    """Render an interactive identity category summary."""

    st.divider()
    st.subheader("Category Explorer")

    try:
        build_category_summary(report)
    except ValueError:
        st.error("Unable to display the category explorer.")
        return

    categories = report["categories"]

    if not categories:
        st.info("No identity categories are available.")
        return

    category_labels = {
        category["category_id"]: category["category_name"]
        for category in categories
    }

    selected_id = st.selectbox(
        "Select an Identity Attack Category",
        options=list(category_labels),
        format_func=lambda category_id: (
            f"{category_labels[category_id]} ({category_id})"
        ),
        key="identity_category_explorer_selection",
    )

    if selected_id is None:
        return

    try:
        detail = build_category_detail(report, selected_id)
    except ValueError:
        st.error("Unable to display the selected category.")
        return

    st.markdown(f"#### {detail['category_name']}")
    st.caption(f"Category ID: {detail['category_id']}")

    columns = st.columns(2)

    with columns[0]:
        st.metric(
            "Mapped Techniques",
            detail["technique_count"],
        )

    with columns[1]:
        st.metric(
            "Associated Threat Actors",
            detail["actor_count"],
        )

    if detail["technique_count"] == 0:
        st.info(
            "This category has no mapped techniques "
            "in the current identity selection."
        )

    st.caption(
        "Counts are based on the project's identity threat "
        "taxonomy and documented MITRE ATT&CK associations. "
        "Techniques may belong to multiple categories, "
        "and actors may appear in multiple categories."
    )

    return selected_id


def render_category_technique_details(
    response: dict[str, Any],
    category_id: str,
) -> None:
    """Render detailed ATT&CK mappings for one identity category."""

    try:
        details = build_category_technique_details(
            response,
            expected_category_id=category_id,
        )
    except ValueError:
        st.error("Unable to display category technique mappings.")
        return

    st.markdown("#### Detailed Technique Mappings")
    st.caption(
        f"{details['category_name']} — "
        f"{details['technique_count']} mapped techniques"
    )

    if not details["rows"]:
        st.info(
            "No ATT&CK techniques are mapped to this category "
            "in the current identity selection."
        )
        return

    st.dataframe(
        details["rows"],
        hide_index=True,
        use_container_width=True,
        column_config={
            "ATT&CK ID": st.column_config.TextColumn(
                "ATT&CK ID"
            ),
            "Technique": st.column_config.TextColumn(
                "Technique"
            ),
            "Rationale": st.column_config.TextColumn(
                "Classification Rationale",
                width="large",
            ),
        },
    )

    st.caption(
        "Classification rationales come from the project's "
        "reference mappings. Categories are project-defined "
        "and are not official MITRE ATT&CK classifications."
    )


def render_category_methodology(
    report: dict[str, Any],
) -> None:
    """Render identity taxonomy methodology and limitations."""

    st.divider()

    try:
        methodology = build_category_methodology(report)
    except ValueError:
        st.error("Unable to display category methodology.")
        return

    with st.expander("Methodology & Limitations", expanded=False):
        st.markdown("#### Classification Framework")

        st.write(methodology["taxonomy"])

        st.caption(
            "Identity attack categories are defined by the "
            "project taxonomy. Classification is based on "
            "documented ATT&CK techniques and the project's "
            "reference mappings."
        )

        st.markdown("#### Coverage & Classification")

        st.write(
            "Selected techniques: "
            f"{methodology['total_techniques']}"
        )
        st.write(
            "Classified techniques: "
            f"{methodology['classified_techniques']}"
        )
        st.write(
            "Technique-category mappings: "
            f"{methodology['total_mappings']}"
        )

        if methodology["coverage_valid"]:
            st.success("Technique classification coverage is valid.")
        else:
            st.warning("Technique classification coverage requires review.")

        st.markdown("#### Analytical Limitations")

        for index, limitation in enumerate(
            methodology["limitations"],
            start=1,
        ):
            st.write(f"{index}. {limitation}")

        st.caption(
            "These limitations are provided by the analytics "
            "backend and reflect the current project methodology."
        )
