"""Initial analytical queries for identity threat intelligence."""

from identity_threat_intelligence.database.database import DATABASE_FILE
from identity_threat_intelligence.database.readonly import (
    open_readonly_connection,
)


def get_top_identity_threat_actors(limit: int = 10) -> list[tuple]:
    """Return groups with the most distinct identity techniques."""

    query = """
    SELECT
        ta.attack_id,
        ta.name,
        COUNT(DISTINCT t.attack_id) AS technique_count

    FROM mitre_actor_technique_relationships AS r

    JOIN threat_actors AS ta
        ON r.actor_id = ta.id

    JOIN techniques AS t
        ON r.technique_id = t.id

    GROUP BY ta.id, ta.attack_id, ta.name

    ORDER BY technique_count DESC, ta.attack_id

    LIMIT ?
    """

    with open_readonly_connection(DATABASE_FILE) as connection:
        connection.row_factory = None
        return connection.execute(query, (limit,)).fetchall()


def get_top_identity_techniques(limit: int = 10) -> list[tuple]:
    """Return techniques associated with the most distinct groups."""

    query = """
    SELECT
        t.attack_id,
        t.name,
        COUNT(DISTINCT ta.id) AS actor_count

    FROM mitre_actor_technique_relationships AS r

    JOIN techniques AS t
        ON r.technique_id = t.id

    JOIN threat_actors AS ta
        ON r.actor_id = ta.id

    GROUP BY t.id, t.attack_id, t.name

    ORDER BY actor_count DESC, t.attack_id

    LIMIT ?
    """

    with open_readonly_connection(DATABASE_FILE) as connection:
        connection.row_factory = None
        return connection.execute(query, (limit,)).fetchall()


def main() -> None:
    """Display initial CTI analytics."""

    print("\nTOP IDENTITY-RELATED THREAT ACTORS")
    print("-" * 65)

    for attack_id, name, count in get_top_identity_threat_actors():

        print(
            f"{attack_id:<10}"
            f"{name[:35]:<37}"
            f"{count}"
        )

    print("\nMOST FREQUENT IDENTITY TECHNIQUES")
    print("-" * 65)

    for attack_id, name, count in get_top_identity_techniques():

        print(
            f"{attack_id:<12}"
            f"{name[:35]:<37}"
            f"{count}"
        )


if __name__ == "__main__":
    main()
