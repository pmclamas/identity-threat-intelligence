
"""Isolated logging configuration for the FastAPI application."""

import logging
import sys


API_LOGGER_NAME = "identity_threat_intelligence.api"

LOG_FORMAT = (
    "%(asctime)s | %(levelname)s | "
    "%(name)s | %(message)s"
)


def configure_api_logging(log_level: str = "INFO") -> logging.Logger:
    """Configure a dedicated API logger without changing root logging."""

    normalized_level = log_level.strip().upper()

    valid_levels = {
        "DEBUG",
        "INFO",
        "WARNING",
        "ERROR",
        "CRITICAL",
    }

    if normalized_level not in valid_levels:
        raise ValueError("Invalid API logging level.")

    logger = logging.getLogger(API_LOGGER_NAME)
    logger.setLevel(getattr(logging, normalized_level))

    # Avoid forwarding records to the root logger.
    logger.propagate = False

    # Reuse a handler previously installed by this function.
    for handler in logger.handlers:
        if getattr(handler, "_iti_api_handler", False):
            handler.setLevel(logging.NOTSET)
            return logger

    handler = logging.StreamHandler(sys.stderr)
    handler.setLevel(logging.NOTSET)
    handler.setFormatter(logging.Formatter(LOG_FORMAT))

    # Identify the handler without modifying other handlers.
    handler._iti_api_handler = True # type: ignore

    logger.addHandler(handler)

    return logger
