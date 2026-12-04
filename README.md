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
- Provide an analyst-oriented API and interactive dashboard.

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

- Python 3.11+
- SQLite
- MITRE ATT&CK Enterprise STIX
- FastAPI — REST API
- Pydantic — API data validation and response schemas
- Uvicorn — ASGI server
- Streamlit — Interactive analytics dashboard
- HTTPX — Server-side HTTP client for the Streamlit dashboard
- Pytest — Automated testing
- Git and GitHub



## Project Status

**V1 features implemented and validated locally; release documentation and publication in progress.**

Historical API baseline (November 24, 2026):

- 532 automated tests passing.
- Transactional MITRE ATT&CK ingestion implemented and validated.
- SQLite persistence, provenance tracking, and analytics implemented.
- Evidence-backed intelligence reporting and validation implemented.
- FastAPI REST API implemented with 14 GET endpoints.
- ATT&CK identifier validation and query resource limits implemented.
- Centralized HTTP error handling and environment-based API configuration.
- Dedicated API logging.
- Centralized read-only SQLite access for analytics and intelligence queries.
- API security regression testing completed within the local V1 scope.

**V1 integration baseline (December 2, 2026):** 799 automated tests passing, 14 full-stack API smoke checks and 24 browser checks across four Streamlit pages. The updated local OpenAPI contract exposes 15 GET operations (including `/health`). These results establish local functional validation, not production readiness.


## Architecture

The platform separates:

1. Intelligence sources
2. Ingestion and normalization
3. Validation and provenance
4. SQLite persistence
5. Enrichment and correlation
6. Analytics
7. Intelligence reporting
8. FastAPI REST API and Streamlit dashboard (implemented)

See [System Architecture](docs/architecture/system-architecture.md).



## REST API

The platform includes a read-only REST API implemented with FastAPI.

The API exposes 15 GET endpoints (1 health and 14 versioned analytical endpoints) covering:

- Service health.
- Analytics overview and rankings.
- Identity attack categories and distribution.
- Shared ATT&CK techniques.
- Threat actor profiles and similarity.
- ATT&CK technique co-occurrence.
- Actor-technique relationships.

### Installation

From the project root, create and activate a Python virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install the project with development dependencies:

```bash
python3 -m pip install -e ".[dev]"
```

### Running the API

Start the Uvicorn development server:

```bash
python3 -m uvicorn identity_threat_intelligence.api.main:app \
  --host 127.0.0.1 \
  --port 8000
```

The API will be available at:

- `http://127.0.0.1:8000/health`
- `http://127.0.0.1:8000/docs`
- `http://127.0.0.1:8000/openapi.json`

The analytics endpoints require the existing project dataset and SQLite database. API startup does not initialize or populate the database.

### Configuration

The API supports environment-based configuration:

| Variable | Default | Description |
|---|---|---|
| `ITI_API_LOG_LEVEL` | `INFO` | API logging level |
| `ITI_API_DOCS_ENABLED` | `true` | Enable or disable interactive documentation and OpenAPI |

Example:

```bash
ITI_API_LOG_LEVEL=WARNING \
ITI_API_DOCS_ENABLED=false \
python3 -m uvicorn identity_threat_intelligence.api.main:app \
  --host 127.0.0.1 \
  --port 8000
```

### Example Requests

```bash
curl http://127.0.0.1:8000/health
```

```bash
curl "http://127.0.0.1:8000/api/v1/analytics/overview"
```

```bash
curl "http://127.0.0.1:8000/api/v1/actors/G0016"
```

```bash
curl "http://127.0.0.1:8000/api/v1/techniques/T1078/actors"
```

### Testing

Run the complete test suite:

```bash
python3 -m pytest -q -W error
```

The API is intended for local, controlled development in V1. It does not currently implement authentication or rate limiting and should not be exposed publicly without additional deployment security controls.


## Interactive Dashboard

The implemented Streamlit dashboard provides four analyst workflows:

- **Intelligence Overview** — metrics, threat actor and technique rankings, and identity category distribution.
- **Threat Actor Analysis** — actor profiles, similarity comparisons, and similar actor pairs.
- **Technique Correlation** — co-occurrence analysis, ranked technique pairs, and actor lookups.
- **Identity Attack Categories** — taxonomy coverage, category distribution, and detailed technique mappings.

Start FastAPI first (as described above), then launch Streamlit in a second terminal with the project's virtual environment activated:

```bash
python3 -m streamlit run src/identity_threat_intelligence/dashboard/app.py \
  --server.address 127.0.0.1 \
  --server.port 8501
```

Open `http://127.0.0.1:8501`. By default, the dashboard connects to `http://127.0.0.1:8000`; override the API origin with `ITI_DASHBOARD_API_URL` if needed. The existing SQLite database and reference datasets must be available to FastAPI. For full installation, usage, troubleshooting, and configuration instructions, see the [Dashboard Installation and User Guide](docs/dashboard/README.md).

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
- [Dashboard Installation and User Guide](docs/dashboard/README.md)
- [REST API Reference](docs/api/README.md)
- [REST API Architecture](docs/api/architecture.md)
- [REST API Security](docs/api/security.md)

## Known Limitations

- MITRE ATT&CK source acquisition is performed separately.
- Identity technique selection is curated.
- Obsolete MITRE records require explicit reconciliation.
- SQLite commit and CSV publication are not jointly atomic.
- Persistent ingestion metadata does not independently establish complete historical database lineage.
- The API and Streamlit dashboard have been validated locally but are not hardened for public deployment.
- The API is designed for local, controlled use and does not currently provide authentication or rate limiting.

## Roadmap

- Extend historical ingestion verification and report-to-ingestion lineage.
- Finalize V1 documentation and release review.
- Publish and verify the V1 release.
- Produce the final professional CTI intelligence report.
- Prepare the public portfolio presentation and technical interview materials.

## License and Attribution

Original project code and project-authored documentation are licensed under the [MIT License](LICENSE).

This project uses MITRE ATT&CK® as an upstream intelligence source. MITRE ATT&CK data and trademarks remain subject to their own terms; see [Third-Party Attribution and Notices](THIRD_PARTY_NOTICES.md). This project is independent and is not affiliated with or endorsed by MITRE.

For the V1 release summary, see [v1.0.0 Release Notes](docs/releases/v1.0.0.md).
