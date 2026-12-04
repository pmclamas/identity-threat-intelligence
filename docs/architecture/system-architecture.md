# System Architecture

## Overview

The Identity Threat Intelligence Analytics Platform is an open-source Cyber Threat Intelligence (CTI) project designed to collect, normalize, correlate, analyze, and report intelligence related to identity-based attacks.

The platform currently uses the MITRE ATT&CK Enterprise STIX dataset as its primary intelligence source.

## Architecture

The platform is organized into the following logical layers:

1. CTI Sources
2. Ingestion and Normalization
3. Data Validation and Provenance
4. CTI Database
5. Enrichment and Correlation
6. Analytics
7. Intelligence Reporting
8. FastAPI REST API and Streamlit Dashboard (implemented)

The architecture separates source processing, database persistence, analytics, and intelligence reporting.

## Technology Stack

### Implemented

- Python
- SQLite
- MITRE ATT&CK STIX
- Pytest
- Git / GitHub
- FastAPI — REST API
- Streamlit — Interactive analytics dashboard
- HTTPX — Server-side dashboard API client

Additional libraries, including Pandas, may support subsequent data processing and visualization components.

## Design Principles

- Modular ingestion and processing
- Source-independent CTI data model
- Normalized CTI entities
- Explicit relationships between entities
- Transactional database updates
- Data integrity and referential consistency
- Reproducible analysis
- Source provenance and ingestion traceability
- Analyst-oriented intelligence outputs
- Test-driven validation

## Initial CTI Focus

The platform focuses on identity-related adversary activity, including:

- Valid Accounts
- Password Spraying
- Brute Force
- Credentials from Password Stores
- Phishing for Credentials

A curated technique selection catalog identifies the ATT&CK techniques included in the initial dataset.

## Transactional Ingestion Pipeline

The ingestion pipeline processes MITRE ATT&CK intelligence using a controlled refresh workflow.

### Stage 1 — Source Snapshots

The pipeline:

1. Loads the Enterprise ATT&CK STIX dataset.
2. Calculates the SHA-256 checksum of the exact source bytes parsed.
3. Loads and validates the identity technique selection catalog.
4. Calculates the checksum of the exact selection bytes parsed.
5. Records checksums for the additional taxonomy reference files.

The selection snapshot is reused across the relevant extraction operations.

The additional taxonomy checksums identify reference file versions; they do not, by themselves, prove that those files participated in technique extraction.

### Stage 2 — Data Preparation

The pipeline prepares the following MITRE ATT&CK entities:

- Identity-related techniques
- Relevant threat actors
- Documented actor-technique STIX relationships

Validation includes selected technique coverage, entity identifiers, duplicate detection, and relationship consistency.

Preparation occurs before opening the database for the refresh transaction.

### Stage 3 — Ingestion Provenance

The pipeline prepares metadata containing:

- Source dataset filename and SHA-256
- Reference taxonomy checksums
- Git revision
- Git working-tree status
- Technique count
- Threat actor count
- Relationship count

Successful ingestion metadata is stored in the SQLite `ingestion_runs` table.

### Stage 4 — Transactional SQLite Refresh

The pipeline executes technique, threat actor, relationship, and ingestion history persistence within one SQLite transaction.

The refresh:

1. Starts a transaction.
2. Checks for obsolete MITRE ATT&CK records.
3. Inserts or updates the selected entities.
4. Verifies persisted identifiers and content.
5. Checks SQLite integrity and foreign key consistency.
6. Records successful ingestion metadata.
7. Commits the transaction.

If a stage fails before commit, the transaction is rolled back.

Obsolete MITRE records are not automatically deleted. Their detection blocks the refresh until an explicit reconciliation strategy is defined.

### Stage 5 — Normalized CSV Publication

The normalized technique dataset is written to a temporary CSV file before the database refresh.

After a successful SQLite commit, the CSV is published using `os.replace()`.

This preserves the previous destination file when the database refresh fails.

SQLite transactions and filesystem replacement are not jointly atomic. A publication failure after the database commit is reported explicitly and requires recovery.

### Stage 6 — Validation

The pipeline has been validated using:

- Unit tests
- Integration tests
- Temporary SQLite databases
- Transaction rollback tests
- Content integrity checks
- Repeatability and idempotence tests
- CSV publication and failure-recovery tests

The validated dataset contains:

| Entity | Count |
|---|---:|
| Identity techniques | 29 |
| Relevant threat actors | 89 |
| Documented STIX relationships | 224 |

The November 17, 2026 validation baseline consists of 301 passing automated tests.

## Database Initialization and Migrations

Database initialization and schema migration are separate operations from the transactional refresh.

The implemented migrations include:

- `001_mitre_enrichment`
- `002_ingestion_provenance`

The ingestion pipeline requires an existing, appropriately migrated SQLite database.

A consistent backup and integrity validation should be performed before applying schema migrations to an existing database.

## Execution

After the database has been initialized and migrated, run the pipeline from the project root with the Python environment configured:

python3 -m identity_threat_intelligence.pipeline

The command executes the transactional refresh and publishes the normalized CSV.

It does not automatically initialize the database schema or apply pending migrations.

## Intelligence and Analytics

The SQLite intelligence dataset supports analyses including:

- Threat actor activity across identity techniques
- Shared techniques between adversary groups
- Technique co-occurrence
- Actor similarity
- Intelligence findings and evidence traceability

The intelligence reporting layer produces structured outputs and performs evidence integrity and STIX provenance validation.

Report generation remains separate from database ingestion.

## Interactive Application Layer

The local V1 provides four Streamlit pages: Intelligence Overview, Threat Actor Analysis, Technique Correlation, and Identity Attack Categories.

The dashboard makes server-side HTTP requests using `dashboard/api_client.py` to access FastAPI analytical endpoints. The API delegates business logic to `AnalyticsService` and uses read-only SQLite access for analytical queries. The HTTP interface exposes 15 GET endpoints, including `/health`.

The dashboard-to-API integration passed a local full-stack smoke test and four-page browser validation. See the [Dashboard Installation and User Guide](../dashboard/README.md) for setup, configuration, and usage.

## Current Limitations

- ATT&CK source acquisition is performed separately.
- The identity technique selection is curated.
- Refreshes reject obsolete MITRE records; automated reconciliation is not implemented.
- Campaign, IOC, and additional external CTI source ingestion remain outside the current ingestion workflow.
- CSV publication and SQLite commit do not share a single atomic transaction.
- Recovery after a failed CSV publication requires controlled reexecution.
- Ingestion provenance records document successful refreshes but do not independently prove every aspect of historical database lineage.
- Intelligence report provenance is not yet automatically reconciled with the persistent `ingestion_runs` history.
- The Streamlit dashboard has been validated for local use only; public or production deployment has not been assessed.
- The API is intended for local, controlled development and does not currently implement authentication or rate limiting.

## Related Documentation

- `docs/architecture/data-model.md`
- `docs/architecture/threat-intelligence-enrichment.md`
- `docs/datasets/data-provenance.md`
- `docs/intelligence/evidence-traceability.md`
- `docs/intelligence/report-validation.md`
- `docs/architecture/transactional-ingestion.md`