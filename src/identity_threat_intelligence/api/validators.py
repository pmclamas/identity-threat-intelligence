
"""Validation patterns for MITRE ATT&CK identifiers."""

ACTOR_ID_PATTERN = r"^G[0-9]{4}$"

TECHNIQUE_ID_PATTERN = r"^T[0-9]{4}(?:\.[0-9]{3})?$"

ACTOR_ID_MAX_LENGTH = 5

TECHNIQUE_ID_MAX_LENGTH = 9
