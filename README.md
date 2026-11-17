# Identity Threat Intelligence Analytics Platform

An open-source, hands-on Cyber Threat Intelligence (CTI) project focused on identity-based attacks, MITRE ATT&CK intelligence, adversary behavior analysis, and evidence-driven intelligence reporting.

## Project Overview

The platform processes MITRE ATT&CK Enterprise STIX data to build a structured intelligence dataset covering identity-related adversary techniques, threat actors, and documented relationships.

It combines data ingestion, normalization, enrichment, correlation, analytics, and intelligence reporting.

The project is being developed as a technical cybersecurity portfolio project.

## Objectives

- Identify identity-related adversary techniques and behaviors.
- Normalize and persist structured CTI data.
- Map threat actors to MITRE ATT&CK techniques.
- Analyze shared techniques, co-occurrence, and adversary similarity.
- Produce structured intelligence findings supported by traceable STIX evidence.
- Maintain source provenance and ingestion integrity.
- Develop an analyst-oriented API and interactive dashboard.

## Current Capabilities

### MITRE ATT&CK Ingestion

- Curated identity-related ATT&CK technique selection.
- Extraction of relevant threat actors and documented relationships.
- Validation of entity identifiers and relationships.
- Transactional SQLite persistence with rollback.
- Detection and rejection of obsolete MITRE records.
- Persistent ingestion history and source checksums.
- Atomic publication of the normalized technique CSV.

### Threat Intelligence Analytics

- Identity technique and threat actor analytics.
- Identity attack category analysis.
- Shared technique identification.
- Technique co-occurrence analysis.
- Threat actor behavioral similarity.
- Structured intelligence findings.

### Intelligence Reporting and Validation

- Evidence-backed intelligence findings.
- STIX relationship traceability.
- Evidence integrity validation.
- Source provenance validation.
- Versioned JSON report schema.
- Report consistency checks.

## Current Dataset

The validated MITRE ATT&CK identity dataset contains:

| Entity | Count |
|---|---:|
| Identity-related techniques | 29 |
| Relevant threat actors | 89 |
| Documented actor-technique relationships | 224 |

These counts describe the currently validated dataset and may change when the ATT&CK source or curated technique selection is updated.

## Technology Stack

**Implemented**

- Python
- SQLite
- MITRE ATT&CK STIX
- Pytest
- Git and GitHub

**Planned**

- FastAPI — REST API
- Streamlit — Interactive analytics dashboard

## Project Status

**Active development — ingestion, analytics, intelligence reporting, and validation implemented.**

As of November 17, 2026:

- 301 automated tests passing.
- Transactional ingestion pipeline validated.
- First production-database refresh completed successfully.
- Ingestion provenance recorded and verified against current source files.
- SQLite integrity checks passed.
- Normalized CSV verified against persisted technique records.

API development, dashboard implementation, final documentation, and the professional CTI intelligence report remain on the project roadmap.

## Architecture

The platform separates:

1. Intelligence sources
2. Ingestion and normalization
3. Validation and provenance
4. SQLite persistence
5. Enrichment and correlation
6. Analytics
7. Intelligence reporting
8. API and dashboard (planned)

See [System Architecture](docs/architecture/system-architecture.md).

## Pipeline Execution

The ingestion pipeline requires an existing SQLite database with the necessary schema migrations applied.

From the project root, with the Python environment configured:

```bash
python3 -m identity_threat_intelligence.pipeline
```

The pipeline prepares validated ATT&CK data, performs a transactional SQLite refresh, records ingestion provenance, and publishes the normalized technique CSV.

**Important:** This command modifies the configured SQLite database and CSV output. It does not automatically initialize the database or apply migrations.

Database backups and migration verification are recommended before running the pipeline against an existing dataset.

## Documentation

- [System Architecture](docs/architecture/system-architecture.md)
- [Transactional Ingestion](docs/architecture/transactional-ingestion.md)
- [Data Model](docs/architecture/data-model.md)
- [MITRE ATT&CK Integration](docs/architecture/mitre-attack-integration.md)
- [Identity Technique Selection](docs/datasets/identity-technique-selection.md)
- [Identity Attack Taxonomy](docs/datasets/identity-attack-taxonomy.md)
- [Data Provenance](docs/datasets/data-provenance.md)
- [Analytics Engine](docs/architecture/analytics-engine.md)
- [Intelligence Layer](docs/intelligence/intelligence-layer.md)
- [Evidence Traceability](docs/intelligence/evidence-traceability.md)
- [Report Validation](docs/intelligence/report-validation.md)

## Known Limitations

- MITRE ATT&CK source acquisition is performed separately.
- Identity technique selection is curated.
- Obsolete MITRE records require explicit reconciliation.
- SQLite commit and CSV publication are not jointly atomic.
- Persistent ingestion metadata does not independently establish complete historical database lineage.
- API and dashboard components are not yet implemented.

## Roadmap

- Extend historical ingestion verification and report-to-ingestion lineage.
- Implement the FastAPI REST API.
- Develop the Streamlit analytics dashboard.
- Complete end-to-end application testing.
- Produce the final professional CTI intelligence report.
- Prepare the public portfolio presentation and technical interview materials.

## License

License selection and publication status to be confirmed.
