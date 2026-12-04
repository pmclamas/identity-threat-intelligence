
"""Configuration for the Streamlit dashboard."""

import os
from dataclasses import dataclass
from urllib.parse import urlsplit


DEFAULT_API_URL = "http://127.0.0.1:8000"
API_URL_ENV_VAR = "ITI_DASHBOARD_API_URL"


@dataclass(frozen=True)
class DashboardSettings:
    """Immutable dashboard configuration."""

    api_base_url: str = DEFAULT_API_URL


def load_dashboard_settings() -> DashboardSettings:
    """Load and validate dashboard settings from the environment."""

    raw_url = os.getenv(API_URL_ENV_VAR, DEFAULT_API_URL)
    api_url = raw_url.strip().rstrip("/")

    try:
        parsed = urlsplit(api_url)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid dashboard API URL.") from exc

    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
        or (port is not None and port == 0)
    ):
        raise ValueError("Invalid dashboard API URL.")

    return DashboardSettings(api_base_url=api_url)
