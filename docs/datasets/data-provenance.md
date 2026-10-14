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

The ingestion pipeline:

1. Loads the MITRE ATT&CK Enterprise STIX bundle.
2. Reads the project's curated identity technique catalog.
3. Identifies matching ATT&CK attack-pattern objects.
4. Excludes revoked and deprecated techniques.
5. Extracts relevant fields.
6. Validates the normalized records.
7. Exports the results to CSV.
8. Imports the records into SQLite.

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

## Licensing and Attribution

MITRE ATT&CK is a trademark of The MITRE Corporation.

Use of ATT&CK content must comply with the applicable
MITRE ATT&CK Terms of Use.

Official terms:
https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
