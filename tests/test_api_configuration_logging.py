
"""Regression tests for API configuration and logging."""

import io
import logging
from dataclasses import FrozenInstanceError

import pytest
from fastapi.testclient import TestClient

from identity_threat_intelligence.api.config import (
    APISettings,
    load_api_settings,
)
from identity_threat_intelligence.api.logging_config import (
    API_LOGGER_NAME,
    configure_api_logging,
)
from identity_threat_intelligence.api.main import create_app


@pytest.fixture
def restore_api_logger():
    """Restore logger configuration after each test."""

    logger = logging.getLogger(API_LOGGER_NAME)

    original_level = logger.level
    original_propagate = logger.propagate

    yield logger

    logger.setLevel(original_level)
    logger.propagate = original_propagate


def test_default_api_settings(monkeypatch):
    """Default settings must be safe and predictable."""

    monkeypatch.delenv("ITI_API_LOG_LEVEL", raising=False)
    monkeypatch.delenv("ITI_API_DOCS_ENABLED", raising=False)

    settings = load_api_settings()

    assert settings.log_level == "INFO"
    assert settings.docs_enabled is True


@pytest.mark.parametrize(
    "level",
    ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
)
def test_valid_environment_log_levels(monkeypatch, level):
    """Supported logging levels must be accepted."""

    monkeypatch.setenv("ITI_API_LOG_LEVEL", level)
    monkeypatch.setenv("ITI_API_DOCS_ENABLED", "true")

    settings = load_api_settings()

    assert settings.log_level == level


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("true", True),
        ("1", True),
        ("yes", True),
        ("false", False),
        ("0", False),
        ("no", False),
    ],
)
def test_boolean_environment_values(
    monkeypatch,
    value,
    expected,
):
    """Boolean environment variables must be parsed correctly."""

    monkeypatch.setenv("ITI_API_LOG_LEVEL", "INFO")
    monkeypatch.setenv("ITI_API_DOCS_ENABLED", value)

    settings = load_api_settings()

    assert settings.docs_enabled is expected


@pytest.mark.parametrize(
    "level",
    ["TRACE", "VERBOSE", ""],
)
def test_invalid_environment_log_levels(monkeypatch, level):
    """Unsupported logging levels must fail explicitly."""

    monkeypatch.setenv("ITI_API_LOG_LEVEL", level)
    monkeypatch.setenv("ITI_API_DOCS_ENABLED", "true")

    with pytest.raises(ValueError):
        load_api_settings()


@pytest.mark.parametrize(
    "value",
    ["maybe", "enabled", ""],
)
def test_invalid_environment_boolean(monkeypatch, value):
    """Ambiguous boolean configuration must be rejected."""

    monkeypatch.setenv("ITI_API_LOG_LEVEL", "INFO")
    monkeypatch.setenv("ITI_API_DOCS_ENABLED", value)

    with pytest.raises(ValueError):
        load_api_settings()


@pytest.mark.parametrize(
    ("docs_enabled", "expected_status"),
    [
        (True, 200),
        (False, 404),
    ],
)
def test_documentation_configuration(
    restore_api_logger,
    docs_enabled,
    expected_status,
):
    """Documentation visibility must respect API settings."""

    app = create_app(
        APISettings(
            log_level="INFO",
            docs_enabled=docs_enabled,
        )
    )

    with TestClient(app) as client:
        for path in (
            "/docs",
            "/redoc",
            "/openapi.json",
        ):
            response = client.get(path)
            assert response.status_code == expected_status

        health = client.get("/health")

    assert health.status_code == 200
    assert len(app.routes) > 0


def test_api_settings_are_immutable():
    """Application settings must not be mutable."""

    settings = APISettings()

    with pytest.raises(FrozenInstanceError):
        settings.log_level = "DEBUG" # type: ignore


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        ("DEBUG", logging.DEBUG),
        ("WARNING", logging.WARNING),
        ("ERROR", logging.ERROR),
    ],
)
def test_logger_respects_configured_level(
    restore_api_logger,
    level,
    expected,
):
    """The API logger must use the requested severity."""

    logger = configure_api_logging(level)

    assert logger.name == API_LOGGER_NAME
    assert logger.level == expected
    assert logger.propagate is False


def test_logging_configuration_is_idempotent(
    restore_api_logger,
):
    """Repeated configuration must not duplicate handlers."""

    logger = configure_api_logging("INFO")
    initial_handlers = tuple(logger.handlers)

    configure_api_logging("DEBUG")
    configure_api_logging("WARNING")

    assert tuple(logger.handlers) == initial_handlers
    assert logger.level == logging.WARNING


def test_logging_does_not_change_root_logger(
    restore_api_logger,
):
    """API configuration must not modify root logging."""

    root = logging.getLogger()

    original_level = root.level
    original_handlers = tuple(root.handlers)

    configure_api_logging("ERROR")

    assert root.level == original_level
    assert tuple(root.handlers) == original_handlers


def test_fastapi_emits_debug_configuration_event(
    restore_api_logger,
):
    """Application creation must emit the expected DEBUG event."""

    logger = configure_api_logging("DEBUG")

    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(
        logging.Formatter("%(levelname)s | %(message)s")
    )

    logger.addHandler(handler)

    try:
        app = create_app(
            APISettings(
                log_level="DEBUG",
                docs_enabled=False,
            )
        )

        output = stream.getvalue()

        assert app.state.api_settings.docs_enabled is False
        assert (
            "DEBUG | FastAPI application configured "
            "(docs_enabled=False)"
        ) in output

    finally:
        logger.removeHandler(handler)
        handler.close()
