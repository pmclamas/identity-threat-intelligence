
"""Technique Correlation dashboard components."""

import math
import re
from typing import Any

import streamlit as st


TECHNIQUE_ID_REGEX = re.compile(
    r"^T[0-9]{4}(?:\.[0-9]{3})?$"
)

ACTOR_ID_REGEX = re.compile(r"^G[0-9]{4}$")


def normalize_technique_id(value: str) -> str:
    """Normalize and validate a MITRE ATT&CK technique ID."""

    if not isinstance(value, str):
        raise ValueError("Invalid ATT&CK technique identifier.")

    technique_id = value.strip().upper()

    if not TECHNIQUE_ID_REGEX.fullmatch(technique_id):
        raise ValueError("Invalid ATT&CK technique identifier.")

    return technique_id


def build_technique_cooccurrence(
    response: dict[str, Any],
) -> dict[str, Any]:
    """Validate co-occurrence metrics for dashboard presentation."""

    if not isinstance(response, dict):
        raise ValueError("Invalid technique co-occurrence data.")

    technique_a = response.get("technique_a")
    technique_b = response.get("technique_b")

    if (
        not isinstance(technique_a, str)
        or not TECHNIQUE_ID_REGEX.fullmatch(technique_a)
        or not isinstance(technique_b, str)
        or not TECHNIQUE_ID_REGEX.fullmatch(technique_b)
        or technique_a == technique_b
    ):
        raise ValueError("Invalid technique co-occurrence data.")

    count_fields = (
        "actors_technique_a",
        "actors_technique_b",
        "shared_actor_count",
    )

    for field in count_fields:
        value = response.get(field)

        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < 0
        ):
            raise ValueError("Invalid technique co-occurrence data.")

    shared_actors = response.get("shared_actors")
    support = response.get("support")
    jaccard = response.get("jaccard_similarity")

    if (
        not isinstance(shared_actors, list)
        or any(
            not isinstance(actor_id, str)
            or not ACTOR_ID_REGEX.fullmatch(actor_id)
            for actor_id in shared_actors
        )
    ):
        raise ValueError("Invalid technique co-occurrence data.")

    for metric in (support, jaccard):
        if (
            isinstance(metric, bool)
            or not isinstance(metric, (int, float))
            or not math.isfinite(metric)
            or not 0 <= metric <= 1
        ):
            raise ValueError("Invalid technique co-occurrence data.")

    count_a = response["actors_technique_a"]
    count_b = response["actors_technique_b"]
    shared_count = response["shared_actor_count"]

    if (
        shared_count != len(shared_actors)
        or len(set(shared_actors)) != len(shared_actors)
        or shared_count > min(count_a, count_b)
    ):
        raise ValueError("Inconsistent technique co-occurrence data.")

    union_count = count_a + count_b - shared_count

    expected_jaccard = (
        shared_count / union_count
        if union_count
        else 0.0
    )

    if abs(jaccard - expected_jaccard) > 0.0001: # type: ignore
        raise ValueError("Inconsistent technique co-occurrence data.")

    if shared_count == 0 and support != 0:
        raise ValueError("Inconsistent technique co-occurrence data.")

    return {
        "technique_a": technique_a,
        "technique_b": technique_b,
        "actors_technique_a": count_a,
        "actors_technique_b": count_b,
        "shared_actor_count": shared_count,
        "shared_actors": shared_actors.copy(),
        "union_actor_count": union_count,
        "support": support,
        "jaccard_similarity": jaccard,
    }


def build_top_cooccurrences(
    pairs: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Validate and format ranked technique co-occurrence pairs."""

    if not isinstance(pairs, list):
        raise ValueError("Invalid top co-occurrences data.")

    result = []

    for pair in pairs:
        if not isinstance(pair, dict):
            raise ValueError("Invalid co-occurrence pair.")

        technique_a = pair.get("technique_a")
        technique_b = pair.get("technique_b")
        hierarchy = pair.get("hierarchy")
        shared_count = pair.get("shared_actor_count")
        shared_actors = pair.get("shared_actors")
        support = pair.get("support")
        jaccard = pair.get("jaccard_similarity")

        if (
            not isinstance(technique_a, str)
            or not TECHNIQUE_ID_REGEX.fullmatch(technique_a)
            or not isinstance(technique_b, str)
            or not TECHNIQUE_ID_REGEX.fullmatch(technique_b)
            or technique_a == technique_b
            or not isinstance(hierarchy, str)
            or not hierarchy.strip()
            or isinstance(shared_count, bool)
            or not isinstance(shared_count, int)
            or shared_count < 0
            or not isinstance(shared_actors, list)
        ):
            raise ValueError("Invalid co-occurrence pair.")

        for metric in (support, jaccard):
            if (
                isinstance(metric, bool)
                or not isinstance(metric, (int, float))
                or not math.isfinite(metric)
                or not 0 <= metric <= 1
            ):
                raise ValueError("Invalid co-occurrence pair.")

        if (
            shared_count != len(shared_actors)
            or any(
                not isinstance(actor_id, str)
                or not ACTOR_ID_REGEX.fullmatch(actor_id)
                for actor_id in shared_actors
            )
            or len(set(shared_actors)) != len(shared_actors)
            or (shared_count == 0 and (support != 0 or jaccard != 0))
            or (shared_count > 0 and (support == 0 or jaccard == 0))
            or support > jaccard + 0.0001 # type: ignore
        ):
            raise ValueError("Inconsistent co-occurrence pair.")

        result.append(
            {
                "Technique A": technique_a,
                "Technique B": technique_b,
                "Hierarchy": hierarchy.replace("_", " ").title(),
                "Shared Actors": shared_count,
                "Support (%)": round(support * 100, 2), # type: ignore
                "Jaccard (%)": round(jaccard * 100, 2), # type: ignore
                "Actor IDs": ", ".join(shared_actors),
            }
        )

    return result


def build_technique_actors(
    actors: list[dict[str, Any]],
) -> list[dict[str, str]]:
    """Validate and prepare actors associated with a technique."""

    if not isinstance(actors, list):
        raise ValueError("Invalid technique actors data.")

    result = []
    seen_actor_ids = set()

    for actor in actors:
        if not isinstance(actor, dict):
            raise ValueError("Invalid technique actor item.")

        actor_id = actor.get("actor_id")
        actor_name = actor.get("actor_name")

        if (
            not isinstance(actor_id, str)
            or not ACTOR_ID_REGEX.fullmatch(actor_id)
            or not isinstance(actor_name, str)
            or not actor_name.strip()
        ):
            raise ValueError("Invalid technique actor item.")

        if actor_id in seen_actor_ids:
            raise ValueError("Duplicate technique actor.")

        seen_actor_ids.add(actor_id)

        result.append(
            {
                "ATT&CK Group ID": actor_id,
                "Threat Actor": actor_name,
            }
        )

    return result


def render_technique_cooccurrence(
    response: dict[str, Any],
) -> None:
    """Render technique co-occurrence metrics and shared actors."""

    try:
        result = build_technique_cooccurrence(response)

    except ValueError:
        st.error("Unable to display technique co-occurrence results.")
        return

    st.markdown("#### Co-occurrence Results")

    st.caption(
        f"{result['technique_a']} vs {result['technique_b']}"
    )

    columns = st.columns(3)

    with columns[0]:
        st.metric(
            "Shared Threat Actors",
            result["shared_actor_count"],
        )

    with columns[1]:
        st.metric(
            "Support",
            f"{result['support'] * 100:.2f}%",
        )

    with columns[2]:
        st.metric(
            "Jaccard Similarity",
            f"{result['jaccard_similarity'] * 100:.2f}%",
        )

    st.progress(float(result["jaccard_similarity"]))

    st.markdown("#### Actor Association Metrics")

    columns = st.columns(3)

    with columns[0]:
        st.metric(
            f"Actors — {result['technique_a']}",
            result["actors_technique_a"],
        )

    with columns[1]:
        st.metric(
            f"Actors — {result['technique_b']}",
            result["actors_technique_b"],
        )

    with columns[2]:
        st.metric(
            "Union of Actors",
            result["union_actor_count"],
        )

    st.markdown("#### Shared Threat Actors")

    if result["shared_actors"]:
        st.dataframe(
            [
                {"ATT&CK Group ID": actor_id}
                for actor_id in result["shared_actors"]
            ],
            hide_index=True,
            use_container_width=True,
        )

    else:
        st.info(
            "No shared threat actors were found "
            "for these techniques."
        )

    with st.expander("Analytical Methodology & Limitations"):
        st.markdown("**Support**")
        st.write(
            "Shared actors divided by the total number of "
            "distinct actors associated with the selected "
            "identity techniques in the dataset."
        )

        st.markdown("**Jaccard Similarity**")
        st.write(
            "Shared actors divided by the union of actors "
            "associated with the two techniques."
        )

        st.markdown("**Limitations**")
        st.write(
            "Co-occurrence reflects documented MITRE ATT&CK "
            "associations. It does not establish attack "
            "sequence, causality, or real-world frequency."
        )


def render_top_cooccurrences(
    pairs: list[dict[str, Any]],
) -> None:
    """Render a ranked table of co-occurring ATT&CK techniques."""

    try:
        prepared = build_top_cooccurrences(pairs)

    except ValueError:
        st.error(
            "Unable to display technique co-occurrence ranking."
        )
        return

    if not prepared:
        st.info(
            "No technique pairs match the selected criteria."
        )
        return

    st.dataframe(
        prepared,
        hide_index=True,
        use_container_width=True,
        column_config={
            "Support (%)": st.column_config.ProgressColumn(
                "Support (%)",
                min_value=0,
                max_value=100,
                format="%.2f%%",
            ),
            "Jaccard (%)": st.column_config.ProgressColumn(
                "Jaccard (%)",
                min_value=0,
                max_value=100,
                format="%.2f%%",
            ),
        },
    )

    st.caption(
        "The ranking reflects documented co-occurrence "
        "between identity-related ATT&CK techniques. "
        "Parent-child relationships may reflect technique "
        "hierarchy rather than independent behavior. "
        "Co-occurrence does not imply causality, attack "
        "sequence, or real-world attack frequency."
    )


def render_technique_actors(
    technique_id: str,
    actors: list[dict[str, Any]],
) -> None:
    """Render threat actors associated with an ATT&CK technique."""

    try:
        valid_id = normalize_technique_id(technique_id)
        prepared = build_technique_actors(actors)

    except ValueError:
        st.error("Unable to display technique actor associations.")
        return

    st.markdown("#### Associated Threat Actors")
    st.caption(f"Technique: {valid_id}")

    st.metric("Documented Threat Actors", len(prepared))

    if prepared:
        st.dataframe(
            prepared,
            hide_index=True,
            use_container_width=True,
        )
    else:
        st.info(
            "No threat actors are documented for this "
            "technique in the selected dataset."
        )

    st.caption(
        "Associations reflect MITRE ATT&CK documentation "
        "for the curated identity-related technique selection. "
        "They do not measure real-world attack frequency."
    )
