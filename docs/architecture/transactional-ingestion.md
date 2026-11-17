# Transactional ATT&CK Ingestion

## Overview

The Identity Threat Intelligence Analytics Platform implements a transactional ingestion pipeline for curated identity-related MITRE ATT&CK intelligence.

The pipeline processes techniques, threat actors, and documented actor-technique relationships, maintaining data integrity, source provenance, and repeatable refresh behavior.

The transactional refresh mechanism was implemented and operationally validated during AR-05 in November 2026.

## Architecture

The ingestion workflow consists of six logical phases:

1. Source snapshot loading
2. Data preparation and validation
3. Provenance metadata preparation
4. CSV staging
5. Transactional SQLite refresh
6. CSV publication

The SQLite database and CSV output are managed separately because they do not share a common transaction mechanism.

## Source Snapshots

The pipeline loads the Enterprise ATT&CK STIX dataset and computes its SHA-256 checksum from the exact bytes parsed.

The curated technique selection catalog is also loaded from a single snapshot and reused across extraction operations.

Checksums are recorded for the following reference files:

- `identity_attack_categories.csv`
- `identity_technique_categories.csv`
- `identity_technique_selection.csv`

The technique selection catalog directly influences extraction.

The other reference file checksums identify their versions but do not independently demonstrate their participation in the extraction process.

## Data Preparation

`refresh_inputs.py` coordinates input preparation.

`refresh_preparation.py` extracts and validates:

- Selected, active identity-related ATT&CK techniques
- Relevant threat actors
- Documented actor-technique STIX relationships

Preparation includes checking entity identifiers, duplicate relationships, and references to selected techniques and known adversary groups.

Input preparation completes before the pipeline opens a SQLite connection for the refresh.

## Transactional SQLite Refresh

`atomic_refresh.py` implements the database transaction.

The refresh requires an existing SQLite database with the necessary migrations applied.

It does not initialize the schema or apply migrations automatically.

The transaction uses `BEGIN IMMEDIATE`.

Within the transaction, the pipeline:

1. Detects obsolete MITRE records.
2. Inserts or updates techniques.
3. Inserts or updates threat actors.
4. Inserts or updates STIX relationships.
5. Verifies persisted identifiers and content.
6. Checks foreign key consistency and SQLite integrity.
7. Inserts the successful ingestion provenance record.
8. Commits the transaction.

If an exception occurs before commit, the transaction is rolled back.

The refresh does not automatically delete obsolete MITRE records.

## Ingestion Provenance

Migration `002_ingestion_provenance` introduces the SQLite `ingestion_runs` table.

Successful refresh records include:

- Ingestion identifier
- Completion timestamp
- Source filename
- Source SHA-256 checksum
- Taxonomy reference checksums
- Git revision, when available
- Git working-tree status, when available
- Technique count
- Threat actor count
- STIX relationship count

The provenance record is inserted within the same transaction as the MITRE entities.

Successful repeated executions create separate ingestion history records without duplicating the underlying MITRE entities.

## CSV Staging and Publication

`csv_publication.py` manages normalized CSV publication.

The pipeline first writes a complete CSV to a temporary file located beside the destination.

After the SQLite refresh commits, `os.replace()` publishes the staged CSV.

If the SQLite transaction fails, the temporary CSV is discarded and the previous destination remains unchanged.

If CSV publication fails after SQLite commit, the database changes remain committed.

The pipeline reports this condition explicitly, and recovery requires a controlled reexecution.

## Failure Handling

| Failure | Expected behavior |
|---|---|
| Invalid STIX source | Stop before opening SQLite |
| Invalid technique selection | Stop during input preparation |
| Missing database | Reject the refresh |
| Missing provenance schema | Reject the refresh |
| Obsolete MITRE records | Reject the refresh |
| Import or integrity failure | Roll back SQLite changes |
| Provenance insertion failure | Roll back SQLite changes |
| CSV staging failure | Stop before SQLite refresh |
| CSV publication failure | Report a post-commit inconsistency |

SQLite commit and filesystem replacement are not jointly atomic.

The implementation does not claim automatic recovery from sudden process termination or system failure.

## Backup and Migration Procedure

Database initialization and migration are separate from the ingestion pipeline.

Before modifying an existing SQLite database:

1. Perform read-only integrity and foreign key checks.
2. Create a consistent backup using the SQLite Backup API.
3. Verify the backup's contents and integrity.
4. Test recovery into an isolated database.
5. Apply pending migrations to a temporary database first.
6. Apply the verified migration to the active database.
7. Validate counts, schema migrations, and integrity again.

Backups are stored outside version control.

## Operational Validation — November 17, 2026

The first transactional refresh of the active SQLite database completed successfully.

| Indicator | Result |
|---|---|
| Ingestion ID | 1 |
| Techniques | 29 |
| Threat actors | 89 |
| STIX relationships | 224 |
| SQLite integrity | `ok` |
| Foreign key violations | 0 |
| Normalized CSV / SQLite content | Matched |
| Source checksum | Matched |
| Taxonomy checksums | Matched |

The validated automated test baseline was 301 passing tests.

The first successful ingestion recorded a dirty Git working tree. Its stored revision therefore does not independently identify the exact uncommitted code used.

## Known Limitations

- Refresh reconciliation for obsolete MITRE records requires manual investigation and an explicit policy.
- SQLite commit and CSV publication are not jointly atomic.
- Recovery after CSV publication failure requires controlled reexecution.
- The implementation does not guarantee crash-level durability of the CSV publication.
- Historical ingestion metadata does not include a full database snapshot or database-state checksum.
- Report provenance is not yet automatically reconciled with ingestion history.
- Additional taxonomy reference checksums do not prove direct participation in technique extraction.
- The workflow currently targets the curated MITRE ATT&CK identity dataset rather than arbitrary CTI sources.

## Related Modules

- `ingestion/refresh_source.py`
- `ingestion/technique_selection.py`
- `ingestion/refresh_inputs.py`
- `ingestion/refresh_preparation.py`
- `ingestion/refresh_metadata.py`
- `ingestion/atomic_refresh.py`
- `ingestion/refresh_integrity.py`
- `ingestion/ingestion_provenance.py`
- `ingestion/csv_publication.py`
- `database/migrate.py`
- `pipeline.py`

All module paths above are relative to `src/identity_threat_intelligence/`.