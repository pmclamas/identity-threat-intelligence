
"""Public error messages and HTTP exception helpers."""

from fastapi import HTTPException


DATABASE_UNAVAILABLE = "Analytics database unavailable"
DATA_SOURCE_UNAVAILABLE = "Analytics data source unavailable"

ACTOR_NOT_FOUND = "Threat actor not found"
TECHNIQUE_NOT_FOUND = (
    "Unknown or unassociated ATT&CK technique"
)

INVALID_ACTOR_IDENTIFIER = "Invalid threat actor identifier"
INVALID_TECHNIQUE_COMPARISON = "Invalid technique comparison"
INVALID_COOCCURRENCE_PARAMETERS = (
    "Invalid co-occurrence parameters"
)

SAME_TECHNIQUE_COMPARISON = (
    "Co-occurrence requires two different techniques."
)


def database_unavailable() -> HTTPException:
    """Create a generic HTTP 503 for an unavailable database."""

    return HTTPException(
        status_code=503,
        detail=DATABASE_UNAVAILABLE,
    )


def data_source_unavailable() -> HTTPException:
    """Create a generic HTTP 503 for an unavailable data source."""

    return HTTPException(
        status_code=503,
        detail=DATA_SOURCE_UNAVAILABLE,
    )
