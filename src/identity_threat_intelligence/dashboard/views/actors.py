
"""Threat Actor Analysis dashboard components."""

import re
from typing import Any

import streamlit as st


ACTOR_ID_REGEX = re.compile(r"^G[0-9]{4}$")


def normalize_actor_id(value: str) -> str:
    """Normalize and validate an ATT&CK group identifier."""

    if not isinstance(value, str):
        raise ValueError("Invalid ATT&CK actor identifier.")

    actor_id = value.strip().upper()

    if not ACTOR_ID_REGEX.fullmatch(actor_id):
        raise ValueError("Invalid ATT&CK actor identifier.")

    return actor_id


def build_actor_profile(
    profile: dict[str, Any],
) -> dict[str, Any]:
    """Validate and prepare a threat actor profile for display."""

    if not isinstance(profile, dict):
        raise ValueError("Invalid threat actor profile.")

    actor_id = profile.get("attack_id")
    name = profile.get("name")
    description = profile.get("description")
    source = profile.get("source")
    aliases = profile.get("aliases")
    techniques = profile.get("techniques")
    technique_count = profile.get("technique_count")

    if (
        not isinstance(actor_id, str)
        or not ACTOR_ID_REGEX.fullmatch(actor_id)
        or not isinstance(name, str)
        or not name.strip()
        or not isinstance(description, str)
        or not isinstance(source, str)
        or not source.strip()
        or not isinstance(aliases, list)
        or not isinstance(techniques, list)
        or isinstance(technique_count, bool)
        or not isinstance(technique_count, int)
        or technique_count < 0
    ):
        raise ValueError("Invalid threat actor profile.")

    if any(
        not isinstance(alias, str) or not alias.strip()
        for alias in aliases
    ):
        raise ValueError("Invalid threat actor profile.")

    if technique_count != len(techniques):
        raise ValueError("Inconsistent threat actor technique count.")

    prepared_techniques = []

    for technique in techniques:
        if not isinstance(technique, dict):
            raise ValueError("Invalid threat actor technique.")

        technique_id = technique.get("attack_id")
        technique_name = technique.get("name")
        tactics = technique.get("tactics")

        if (
            not isinstance(technique_id, str)
            or not re.fullmatch(
                r"T[0-9]{4}(?:\.[0-9]{3})?",
                technique_id,
            )
            or not isinstance(technique_name, str)
            or not technique_name.strip()
            or not isinstance(tactics, str)
        ):
            raise ValueError("Invalid threat actor technique.")

        prepared_techniques.append(
            {
                "ATT&CK ID": technique_id,
                "Technique": technique_name,
                "Tactics": tactics.replace("-", " ").title(),
            }
        )

    return {
        "attack_id": actor_id,
        "name": name,
        "description": description,
        "source": source,
        "aliases": aliases.copy(),
        "technique_count": technique_count,
        "techniques": prepared_techniques,
    }


def build_actor_similarity(
    similarity: dict[str, Any],
) -> dict[str, Any]:
    """Validate an actor similarity response for presentation."""

    if not isinstance(similarity, dict):
        raise ValueError("Invalid actor similarity data.")

    actor_a = similarity.get("actor_a")
    actor_b = similarity.get("actor_b")

    if (
        not isinstance(actor_a, str)
        or not ACTOR_ID_REGEX.fullmatch(actor_a)
        or not isinstance(actor_b, str)
        or not ACTOR_ID_REGEX.fullmatch(actor_b)
    ):
        raise ValueError("Invalid actor similarity data.")

    count_fields = (
        "techniques_actor_a",
        "techniques_actor_b",
        "shared_techniques_count",
        "union_techniques_count",
    )

    for field in count_fields:
        value = similarity.get(field)

        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < 0
        ):
            raise ValueError("Invalid actor similarity data.")

    shared = similarity.get("shared_techniques")
    score = similarity.get("similarity_score")

    if (
        not isinstance(shared, list)
        or any(
            not isinstance(item, str)
            or not re.fullmatch(
                r"T[0-9]{4}(?:\.[0-9]{3})?",
                item,
            )
            for item in shared
        )
        or isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not 0 <= score <= 1
    ):
        raise ValueError("Invalid actor similarity data.")

    shared_count = similarity["shared_techniques_count"]
    union_count = similarity["union_techniques_count"]

    if (
        shared_count != len(shared)
        or shared_count > union_count
        or shared_count > similarity["techniques_actor_a"]
        or shared_count > similarity["techniques_actor_b"]
    ):
        raise ValueError("Inconsistent actor similarity data.")


    techniques_a = similarity["techniques_actor_a"]
    techniques_b = similarity["techniques_actor_b"]

    expected_union = techniques_a + techniques_b - shared_count

    if union_count != expected_union:
        raise ValueError("Inconsistent actor similarity data.")

    expected_score = (
        shared_count / union_count
        if union_count > 0
        else 0.0
    )

    if abs(score - expected_score) > 0.0001:
        raise ValueError("Inconsistent actor similarity data.")

    if len(set(shared)) != len(shared):
        raise ValueError("Inconsistent actor similarity data.")


    return {
        **similarity,
        "shared_techniques": shared.copy(),
        "similarity_percent": score * 100,
    }


def build_shared_actor_techniques(
    techniques: list[dict[str, Any]],
) -> list[dict[str, str]]:
    """Validate and prepare shared ATT&CK techniques."""

    if not isinstance(techniques, list):
        raise ValueError("Invalid shared techniques data.")

    result = []

    for item in techniques:
        if not isinstance(item, dict):
            raise ValueError("Invalid shared technique item.")

        technique_id = item.get("technique_id")
        technique_name = item.get("technique_name")

        if (
            not isinstance(technique_id, str)
            or not re.fullmatch(
                r"T[0-9]{4}(?:\.[0-9]{3})?",
                technique_id,
            )
            or not isinstance(technique_name, str)
            or not technique_name.strip()
        ):
            raise ValueError("Invalid shared technique item.")

        result.append(
            {
                "ATT&CK ID": technique_id,
                "Technique": technique_name,
            }
        )

    return result


def build_similar_actor_pairs(
    pairs: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Validate and prepare similar actor pairs for display."""

    if not isinstance(pairs, list):
        raise ValueError("Invalid similar actor pairs data.")

    result = []

    for pair in pairs:
        if not isinstance(pair, dict):
            raise ValueError("Invalid similar actor pair.")

        actor_a = pair.get("actor_a")
        actor_b = pair.get("actor_b")
        shared_count = pair.get("shared_techniques_count")
        shared = pair.get("shared_techniques")
        score = pair.get("similarity_score")

        if (
            not isinstance(actor_a, str)
            or not ACTOR_ID_REGEX.fullmatch(actor_a)
            or not isinstance(actor_b, str)
            or not ACTOR_ID_REGEX.fullmatch(actor_b)
            or actor_a == actor_b
            or isinstance(shared_count, bool)
            or not isinstance(shared_count, int)
            or shared_count < 0
            or not isinstance(shared, list)
            or isinstance(score, bool)
            or not isinstance(score, (int, float))
            or not 0 <= score <= 1
        ):
            raise ValueError("Invalid similar actor pair.")

        if (
            len(shared) != shared_count
            or any(
                not isinstance(technique_id, str)
                or not re.fullmatch(
                    r"T[0-9]{4}(?:\.[0-9]{3})?",
                    technique_id,
                )
                for technique_id in shared
            )
            or len(set(shared)) != len(shared)
        ):
            raise ValueError("Inconsistent similar actor pair.")

        result.append(
            {
                "Actor A": actor_a,
                "Actor B": actor_b,
                "Shared Techniques": shared_count,
                "Similarity (%)": round(score * 100, 2),
                "ATT&CK Techniques": ", ".join(shared),
            }
        )

    return result


def render_actor_profile(
    profile: dict[str, Any],
) -> None:
    """Render an identity-focused threat actor profile."""

    try:
        actor = build_actor_profile(profile)
    except ValueError:
        st.error("Unable to display the threat actor profile.")
        return

    st.subheader(actor["name"])
    st.caption(
        f"ATT&CK Group: {actor['attack_id']} "
        f"| Source: {actor['source']}"
    )

    technique_column, alias_column = st.columns(2)

    with technique_column:
        st.metric(
            "Identity Techniques",
            actor["technique_count"],
        )

    with alias_column:
        st.metric(
            "Known Aliases",
            len(actor["aliases"]),
        )

    with st.expander("Threat Actor Description"):
        if actor["description"].strip():
            st.write(actor["description"])
        else:
            st.info("No description available.")

    with st.expander("Known Aliases"):
        if actor["aliases"]:
            for alias in actor["aliases"]:
                st.write(f"• {alias}")
        else:
            st.info("No aliases available.")

    st.markdown("#### Identity-related ATT&CK Techniques")

    if actor["techniques"]:
        st.dataframe(
            actor["techniques"],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info(
            "No identity-related techniques documented "
            "for this actor."
        )


def render_actor_comparison(
    similarity: dict[str, Any],
    shared_techniques: list[dict[str, Any]],
) -> None:
    """Render actor similarity and shared techniques."""

    try:
        prepared = build_actor_similarity(similarity)
        techniques = build_shared_actor_techniques(
            shared_techniques
        )

        if len(techniques) != prepared["shared_techniques_count"]:
            raise ValueError("Inconsistent shared technique count.")

        shared_ids = {
            item["ATT&CK ID"] for item in techniques
        }

        if shared_ids != set(prepared["shared_techniques"]):
            raise ValueError("Inconsistent shared techniques.")

    except ValueError:
        st.error("Unable to display actor comparison results.")
        return

    st.markdown("#### Similarity Results")
    st.caption(
        f"{prepared['actor_a']} vs {prepared['actor_b']}"
    )

    st.metric(
        "Jaccard Similarity",
        f"{prepared['similarity_percent']:.2f}%",
    )

    st.progress(
        float(prepared["similarity_score"])
    )

    columns = st.columns(4)

    values = (
        ("Actor A Techniques", prepared["techniques_actor_a"]),
        ("Actor B Techniques", prepared["techniques_actor_b"]),
        ("Shared Techniques", prepared["shared_techniques_count"]),
        ("Union of Techniques", prepared["union_techniques_count"]),
    )

    for column, (label, value) in zip(
        columns,
        values,
        strict=True,
    ):
        with column:
            st.metric(label, value)

    st.markdown("#### Shared ATT&CK Techniques")

    if techniques:
        st.dataframe(
            techniques,
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No shared identity techniques were found.")

    st.caption(
        "Similarity is based on documented identity-related "
        "ATT&CK techniques. It does not establish operational "
        "collaboration, shared attribution, or threat severity."
    )


def render_similar_actor_pairs(
    pairs: list[dict[str, Any]],
) -> None:
    """Render a ranked table of similar ATT&CK actor pairs."""

    try:
        prepared = build_similar_actor_pairs(pairs)
    except ValueError:
        st.error("Unable to display similar actor pairs.")
        return

    if not prepared:
        st.info(
            "No actor pairs match the selected criteria."
        )
        return

    st.dataframe(
        prepared,
        hide_index=True,
        use_container_width=True,
        column_config={
            "Similarity (%)": st.column_config.ProgressColumn(
                "Similarity (%)",
                min_value=0,
                max_value=100,
                format="%.2f%%",
            ),
        },
    )

    st.caption(
        "Similarity reflects overlap between documented "
        "identity-related ATT&CK techniques. A high score "
        "does not establish shared attribution, collaboration, "
        "or threat severity."
    )
