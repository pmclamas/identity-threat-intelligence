# Data Provenance

## Project

Identity Threat Intelligence Analytics Platform

## Primary Data Source

MITRE ATT&CK Enterprise

Official website:
https://attack.mitre.org/

STIX data repository:
https://github.com/mitre-attack/attack-stix-data

Dataset:
enterprise-attack.json

## Data Format

STIX 2.1 JSON

## Data Acquisition

The dataset is downloaded manually from the official MITRE
ATT&CK STIX data repository.

The original dataset is stored locally at:

data/raw/enterprise-attack.json

Raw data is excluded from Git version control.

## Data Processing

The transactional ingestion pipeline:

1. Loads the MITRE ATT&CK Enterprise STIX bundle and calculates the SHA-256 checksum of the exact bytes parsed.
2. Loads and validates the curated identity technique selection catalog from a consistent snapshot.
3. Records checksums for the additional taxonomy reference files.
4. Extracts selected, active ATT&CK techniques.
5. Extracts relevant threat actors and documented actor-technique STIX relationships.
6. Validates normalized entities, identifiers, and relationships.
7. Prepares ingestion provenance metadata.
8. Stages the normalized technique CSV in a temporary file.
9. Executes the MITRE data refresh and provenance recording in one SQLite transaction.
10. Verifies persisted content, referential integrity, and database integrity before commit.
11. Publishes the normalized CSV after a successful SQLite commit.

Database schema initialization and migrations are performed separately from the transactional ingestion workflow.

The pipeline rejects obsolete MITRE records instead of deleting them automatically.

SQLite commit and CSV publication are not jointly atomic. A failure after database commit may require controlled reexecution.

## Curated Technique Catalog

Location:

data/reference/identity_technique_selection.csv

The catalog contains 29 selected ATT&CK technique IDs.

Each entry includes:

- ATT&CK technique ID
- Project-defined category
- Selection rationale

The categories are maintained by this project and are not
official MITRE ATT&CK classifications.

## Data Storage

Normalized CSV:

data/processed/identity_techniques.csv

SQLite database:

data/processed/identity_threat_intelligence.db

## Data Limitations

MITRE ATT&CK documents adversary behaviors and techniques.

The presence of a technique in this dataset does not establish
that a specific threat actor used it in a particular incident.

The dataset does not provide:

- Real-time threat detection
- Evidence of active compromise
- Incident-specific attribution
- Organization-specific exposure
- Confirmed campaign activity

Such conclusions require additional intelligence sources
and supporting evidence.


## Source Manifest

The project maintains a source manifest at:

`data/reference/source_manifest.json`

The manifest records metadata about the original MITRE ATT&CK
STIX dataset, including its SHA-256 checksum.

The source manifest provides a reference for detecting changes
to the source dataset.

A matching checksum confirms that the current file contents
match the checksum recorded in the manifest.

It does not prove that the SQLite database was populated
from that exact file.

## Persistent Ingestion Provenance

AR-05 introduced persistent ingestion metadata through the SQLite `ingestion_runs` table, created by migration `002_ingestion_provenance`.

Each successful transactional refresh records:

- Ingestion identifier
- Completion timestamp
- Source dataset filename
- Source dataset SHA-256 checksum
- SHA-256 checksums for the three taxonomy reference files
- Git revision, when available
- Git working-tree dirty status, when available
- Number of techniques processed
- Number of threat actors processed
- Number of actor-technique relationships processed

The ingestion record is inserted within the same SQLite transaction as the MITRE entities.

If the transaction fails before commit, the ingestion metadata and the associated MITRE changes are rolled back together.

A successful reexecution adds another ingestion history record while preserving entity idempotence.

### Initial Operational Validation

On November 17, 2026, the first refresh using the transactional ingestion pipeline completed successfully.

The validated database contained:

| Entity | Count |
|---|---:|
| Identity techniques | 29 |
| Relevant threat actors | 89 |
| Documented STIX relationships | 224 |
| Successful ingestion records | 1 |

The ingestion was recorded with ID `1`.

The stored source and taxonomy checksums matched the corresponding files during post-refresh validation.

SQLite integrity validation returned `ok`, with zero foreign key violations.

The recorded Git working-tree status was dirty. Consequently, the stored Git revision alone is insufficient to reproduce the exact uncommitted code used for that execution.

### Scope of Ingestion Provenance

Persistent ingestion metadata provides an auditable history of successful MITRE refresh operations.

It does not independently establish:

- A complete historical snapshot of every database table
- A cryptographic digest of the resulting database state
- Historical reconstruction of uncommitted source code
- The correctness of the original MITRE ATT&CK intelligence
- Automatic linkage between an intelligence report and a specific ingestion run

The additional taxonomy file checksums identify reference file versions. They do not, by themselves, demonstrate that those files participated in technique extraction.

## Report Provenance Metadata

Enriched intelligence reports include a `provenance` object
generated by:

`src/identity_threat_intelligence/intelligence/report_provenance.py`

The object records the following information.

### Report Generation

- UTC generation timestamp
- Report generation parameters
- Git revision, when available
- Git working-tree status, when available

### Source Dataset

- Source filename
- Current source SHA-256 checksum
- Manifest verification status
- SHA-256 checksum recorded in the manifest
- Bundle identifier recorded in the manifest, when available
- Manifest generation timestamp, when available

The manifest verification status can be:

- `matched`: current source hash matches the manifest
- `mismatched`: current source hash differs from the manifest
- `missing`: the manifest is unavailable

### Taxonomy Reference Files

SHA-256 checksums are recorded for:

- `identity_attack_categories.csv`
- `identity_technique_categories.csv`
- `identity_technique_selection.csv`

These checksums allow subsequent detection of changes
to the taxonomy reference files.

### Database Metadata

The provenance object records:

- Database filename
- Whether the database file exists
- Whether source lineage has been verified
- Database lineage status

The current implementation reports:

`source_lineage_verified: false`

`lineage_status: not_recorded`

These fields explicitly identify an outstanding limitation.

## Evidence Source Verification

The platform validates attached evidence against the supplied
original STIX bundle.

The source provenance validator checks:

- STIX relationship identifiers
- Relationship object types
- Relationship types
- Revoked or deprecated objects
- Actor and technique object references
- ATT&CK identifiers
- Relationship descriptions
- External references

This verification establishes consistency between attached
evidence and the supplied STIX objects.

It does not independently verify the truth of every intelligence
claim documented by MITRE ATT&CK.

## Provenance Limitations

The platform implements several complementary provenance mechanisms.

### Source Manifest Verification

Source manifest verification compares the current MITRE ATT&CK dataset checksum with the checksum recorded in the saved source manifest.

A match confirms checksum consistency between those two representations.

It does not independently establish how the database was populated.

### Evidence Source Validation

Evidence source validation verifies that attached intelligence evidence is consistent with the supplied STIX bundle.

It does not independently establish the factual accuracy of the underlying intelligence claims.

### Persistent Ingestion History

The `ingestion_runs` table records successful MITRE data refreshes, including source checksums, taxonomy checksums, execution timestamps, code revision metadata, and entity counts.

The refresh mechanism also validates the content of persisted MITRE entities before commit.

However, this historical record does not include a complete snapshot or cryptographic digest of the resulting database state.

### Report-to-Ingestion Lineage

Automatic reconciliation between intelligence report provenance and the persistent ingestion history has not yet been implemented.

The current report provenance generator continues to report:

- `source_lineage_verified: false`
- `lineage_status: not_recorded`

These fields describe the current limitations of the report provenance implementation. They do not indicate that the `ingestion_runs` table is absent.

Therefore, a report with matching source checksums and validated STIX evidence must not automatically be interpreted as proof that its underlying database state was produced by a particular recorded ingestion.

Linking report generation to a verified ingestion record remains future work.

## Licensing and Attribution

MITRE ATT&CK is a trademark of The MITRE Corporation.

Use of ATT&CK content must comply with the applicable
MITRE ATT&CK Terms of Use.

Official terms:
https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
