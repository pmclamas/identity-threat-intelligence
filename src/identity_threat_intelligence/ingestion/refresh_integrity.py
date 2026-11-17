
"""Preflight integrity checks for MITRE ATT&CK data refreshes."""

import json
import sqlite3
from typing import Any

def find_obsolete_mitre_records(
    connection: sqlite3.Connection,
    prepared: dict[str, Any],
) -> dict[str, list[str]]:
    """Identify existing MITRE records absent from prepared data.

    This function performs read-only queries and never deletes records.
    """

    expected = {
        "techniques": {
            item["attack_id"]
            for item in prepared["techniques"]
        },
        "threat_actors": {
            item["attack_id"]
            for item in prepared["actors"]
        },
        "relationships": {
            item["relationship_stix_id"]
            for item in prepared["relationships"]
        },
    }

    actual = {
        "techniques": {
            row[0]
            for row in connection.execute(
                """
                SELECT attack_id
                FROM techniques
                WHERE source = 'MITRE ATT&CK'
                """
            )
        },
        "threat_actors": {
            row[0]
            for row in connection.execute(
                """
                SELECT attack_id
                FROM threat_actors
                WHERE source = 'MITRE ATT&CK'
                """
            )
        },
        "relationships": {
            row[0]
            for row in connection.execute(
                """
                SELECT relationship_stix_id
                FROM mitre_actor_technique_relationships
                WHERE source = 'MITRE ATT&CK'
                """
            )
        },
    }

    return {
        name: sorted(actual[name] - expected[name])
        for name in expected
    }


def assert_no_obsolete_mitre_records(
    connection: sqlite3.Connection,
    prepared: dict[str, Any],
) -> None:
    """Block refreshes that would leave obsolete MITRE records."""

    obsolete = find_obsolete_mitre_records(
        connection,
        prepared,
    )

    if any(obsolete.values()):
        raise ValueError(
            "Obsolete MITRE ATT&CK records detected; "
            f"refresh requires reconciliation: {obsolete}"
        )



def assert_persisted_techniques_match(
    connection: sqlite3.Connection,
    techniques: list[dict],
) -> None:
    """Verify that persisted MITRE techniques match prepared records."""

    expected = {
        technique["attack_id"]: (
            technique["name"],
            technique["description"],
            technique["tactics"],
            technique["url"],
            int(technique["is_subtechnique"]),
        )
        for technique in techniques
    }

    rows = connection.execute(
        """
        SELECT
            attack_id,
            name,
            description,
            tactics,
            url,
            is_subtechnique
        FROM techniques
        WHERE source = 'MITRE ATT&CK'
        """
    ).fetchall()

    actual = {
        attack_id: (
            name,
            description,
            tactics,
            url,
            is_subtechnique,
        )
        for (
            attack_id,
            name,
            description,
            tactics,
            url,
            is_subtechnique,
        ) in rows
    }

    if actual != expected:
        raise RuntimeError(
            "Persisted MITRE techniques do not match "
            "the prepared dataset."
        )


def assert_persisted_actors_match(
    connection: sqlite3.Connection,
    actors: list[dict],
) -> None:
    """Verify that persisted MITRE actors match prepared records."""

    expected = {
        actor["attack_id"]: (
            actor["name"],
            actor["description"],
            actor["stix_id"],
            actor["aliases"],
        )
        for actor in actors
    }

    rows = connection.execute(
        """
        SELECT
            attack_id,
            name,
            description,
            stix_id,
            aliases
        FROM threat_actors
        WHERE source = 'MITRE ATT&CK'
        """
    ).fetchall()

    actual = {}

    for attack_id, name, description, stix_id, aliases in rows:
        try:
            parsed_aliases = json.loads(aliases)
        except (TypeError, ValueError) as exc:
            raise RuntimeError(
                f"Invalid persisted aliases for actor {attack_id}."
            ) from exc

        actual[attack_id] = (
            name,
            description,
            stix_id,
            parsed_aliases,
        )

    if len(rows) != len(actual) or actual != expected:
        raise RuntimeError(
            "Persisted MITRE threat actors do not match "
            "the prepared dataset."
        )



def assert_persisted_relationships_match(
    connection: sqlite3.Connection,
    relationships: list[dict],
) -> None:
    """Verify persisted MITRE relationships and their references."""

    expected = {
        item["relationship_stix_id"]: (
            item["actor_attack_id"],
            item["technique_attack_id"],
            item["description"],
            item["external_references"],
        )
        for item in relationships
    }

    rows = connection.execute(
        """
        SELECT
            r.relationship_stix_id,
            a.attack_id,
            t.attack_id,
            r.description,
            r.external_references
        FROM mitre_actor_technique_relationships AS r
        JOIN threat_actors AS a
            ON a.id = r.actor_id
        JOIN techniques AS t
            ON t.id = r.technique_id
        WHERE r.source = 'MITRE ATT&CK'
        """
    ).fetchall()

    actual = {}

    for (
        relationship_id,
        actor_attack_id,
        technique_attack_id,
        description,
        external_references,
    ) in rows:
        try:
            references = json.loads(external_references)
        except (TypeError, ValueError) as exc:
            raise RuntimeError(
                "Invalid persisted external references for "
                f"relationship {relationship_id}."
            ) from exc

        actual[relationship_id] = (
            actor_attack_id,
            technique_attack_id,
            description,
            references,
        )

    if len(rows) != len(actual) or actual != expected:
        raise RuntimeError(
            "Persisted MITRE relationships do not match "
            "the prepared dataset."
        )