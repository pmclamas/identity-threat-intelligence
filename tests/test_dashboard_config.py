
"""Tests for Streamlit dashboard configuration."""

import pytest

from identity_threat_intelligence.dashboard.config import (
    DashboardSettings,
    load_dashboard_settings,
)


def test_default_api_url(monkeypatch):
    monkeypatch.delenv("ITI_DASHBOARD_API_URL", raising=False)

    settings = load_dashboard_settings()

    assert isinstance(settings, DashboardSettings)
    assert settings.api_base_url == "http://127.0.0.1:8000"


def test_custom_api_url(monkeypatch):
    monkeypatch.setenv(
        "ITI_DASHBOARD_API_URL",
        "https://api.example.com:8443/",
    )

    settings = load_dashboard_settings()

    assert settings.api_base_url == "https://api.example.com:8443"


@pytest.mark.parametrize(
    "invalid_url",
    [
        "",
        "localhost:8000",
        "ftp://localhost:8000",
        "http://",
        "http://localhost:0",
        "http://localhost:invalid",
        "http://user:password@localhost:8000",
        "http://localhost:8000/api/v1",
        "http://localhost:8000?debug=true",
        "http://localhost:8000/#section",
    ],
)
def test_invalid_api_url(monkeypatch, invalid_url):
    monkeypatch.setenv("ITI_DASHBOARD_API_URL", invalid_url)

    with pytest.raises(ValueError, match="Invalid dashboard API URL"):
        load_dashboard_settings()


def test_settings_are_immutable():
    settings = DashboardSettings()

    with pytest.raises(AttributeError):
        settings.api_base_url = "http://localhost:9000" # type: ignore
