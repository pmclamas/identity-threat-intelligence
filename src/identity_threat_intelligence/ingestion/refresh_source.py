
"""Load an immutable STIX source snapshot with its checksum."""

import hashlib
import json
from pathlib import Path
from typing import Any

# Esta função:
# Lê o ficheiro uma única vez, calcula o hash SHA-256 dos bytes carregados e interpreta esses mesmos bytes como JSON.
# Confirma a estrutura do bundle STIX, garantindo que é um objeto JSON com uma lista de objetos não vazia.
# Devolve uma tupla contendo o bundle STIX e o hash SHA-256 correspondente.
# Não modifica o ficheiro original, apenas lê e processa os dados para validação e integridade.
# Nem modifica o Source Manifest ou SQLite.

def load_source_snapshot(
    source_file: Path,
) -> tuple[dict[str, Any], str]:
    """Parse a STIX bundle and hash the exact bytes parsed."""

    source_bytes = source_file.read_bytes()

    source_sha256 = hashlib.sha256(
        source_bytes
    ).hexdigest()

    bundle = json.loads(
        source_bytes.decode("utf-8")
    )

    if not isinstance(bundle, dict):
        raise ValueError("STIX bundle must be a JSON object.")

    if bundle.get("type") != "bundle":
        raise ValueError("Invalid STIX bundle type.")

    objects = bundle.get("objects")

    if not isinstance(objects, list) or not objects:
        raise ValueError(
            "STIX bundle must contain a non-empty objects list."
        )

    return bundle, source_sha256