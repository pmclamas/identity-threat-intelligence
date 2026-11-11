# Auxiliary scripts — Identity Threat Intelligence
This directory contains supporting scripts for validation, diagnostics, and development tasks.
They are intended to read project data; they do not call pipeline initialization or database writes.

## Validation

- `validate_category_coverage.py`: taxonomy coverage.
- `validate_evidence_mapping.py`: known group–technique pair and first co-occurrence finding.
- `validate_enriched_report.py`: report counts and traceability summary.
- `audit_evidence_integrity.py`: integrity audit for attached evidence.
- `validate_source_provenance.py`: correspondence with the original STIX bundle.

## Diagnostics

- `inspect_stix_evidence.py`: fields and comparison with the original relationship.
- `inspect_category_taxonomy.py`: taxonomy definitions and mapping counts.
- `inspect_database_schema.py`: tables and columns from SQLite in read-only mode.


From the project root with the project environment activated:
```bash
python3 scripts/validation/validate_category_coverage.py
python3 scripts/validation/validate_source_provenance.py
python3 scripts/diagnostics/inspect_stix_evidence.py
```

## Guidelines

- Scripts must not modify production data by default.
- Validation scripts must use read-only database access.
- Automated regression tests belong in `tests/`.
- Scripts should reuse existing application modules.
- New scripts must have a documented purpose.