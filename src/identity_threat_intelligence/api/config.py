
"""Environment-based configuration for the FastAPI application."""

import os
from dataclasses import dataclass


VALID_LOG_LEVELS = frozenset(
    {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
)


@dataclass(frozen=True)
class APISettings:
    """Immutable configuration for the HTTP API."""

    log_level: str = "INFO"
    docs_enabled: bool = True


def _parse_boolean(value: str) -> bool:
    """Parse a strict boolean environment variable."""

    normalized = value.strip().lower()

    if normalized in {"true", "1", "yes"}:
        return True

    if normalized in {"false", "0", "no"}:
        return False

    raise ValueError(
        "Boolean configuration must be true or false."
    )


def load_api_settings() -> APISettings:
    """Load and validate configuration from environment variables."""

    log_level = os.getenv(
        "ITI_API_LOG_LEVEL",
        "INFO",
    ).strip().upper()

    if log_level not in VALID_LOG_LEVELS:
        raise ValueError(
            "Invalid ITI_API_LOG_LEVEL configuration."
        )

    docs_enabled = _parse_boolean(
        os.getenv(
            "ITI_API_DOCS_ENABLED",
            "true",
        )
    )

    return APISettings(
        log_level=log_level,
        docs_enabled=docs_enabled,
    )
