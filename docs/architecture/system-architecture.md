# System Architecture

## Overview

The Identity Threat Intelligence Analytics Platform is designed
to collect, normalize, correlate and analyze cyber threat
intelligence related to identity-based attacks.

## Architecture

The initial architecture consists of the following layers:

1. CTI Sources
2. Ingestion
3. Normalization
4. CTI Database
5. Analytics
6. Search and Correlation
7. Intelligence Output

## Initial Technology Stack

- Python
- SQLite
- Pandas
- MITRE ATT&CK
- FastAPI
- Streamlit

## Design Principles

- Modular ingestion
- Source-independent data model
- Normalized CTI entities
- Explicit relationships between entities
- Reproducible analysis
- Analyst-oriented outputs

## Initial CTI Focus

The project initially focuses on identity-related attacks,
including:

- Valid Accounts
- Password Spraying
- Brute Force
- Credentials from Password Stores
- Phishing for Credentials

## Ingestion Pipeline

The ingestion pipeline coordinates the following stages:

1. Source dataset validation
2. STIX JSON loading
3. Identity-related technique extraction
4. Data validation
5. CSV normalization and export
6. SQLite schema initialization
7. Technique persistence
8. Database verification

### Execution

Run the pipeline from the project root:

```bash
python -m identity_threat_intelligence.pipeline```

### Current Source
MITRE ATT&CK Enterprise STIX dataset
#### Current limitations
- Source download is performed separately.
- The initial technique selection is curated.
- Threat actor, campaign, report and IOC ingestion are not yet implemented.
- Dataset version tracking is planned for a later interation.
