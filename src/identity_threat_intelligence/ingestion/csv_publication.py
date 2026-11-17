
"""Stage and atomically publish normalized ATT&CK CSV files."""

import os
import tempfile
from pathlib import Path

from identity_threat_intelligence.ingestion.mitre_attack import (
    save_techniques,
)


def stage_techniques_csv(
    techniques: list[dict],
    output_file: Path,
) -> Path:
    """Create a complete temporary CSV beside its destination."""

    output_file.parent.mkdir(parents=True, exist_ok=True)

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{output_file.name}.",
        suffix=".tmp",
        dir=output_file.parent,
    )

    os.close(descriptor)

    temporary_file = Path(temporary_name)

    try:
        save_techniques(techniques, temporary_file)
    except Exception:
        temporary_file.unlink(missing_ok=True)
        raise

    return temporary_file


def publish_staged_csv(
    temporary_file: Path,
    output_file: Path,
) -> None:
    """Atomically replace the destination with a staged CSV."""

    os.replace(temporary_file, output_file)


def discard_staged_csv(temporary_file: Path) -> None:
    """Discard a staged CSV without changing the destination."""

    temporary_file.unlink(missing_ok=True)