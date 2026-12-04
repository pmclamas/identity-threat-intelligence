
# Intelligence Layer

## Purpose

Transform analytical results derived from MITRE ATT&CK into
structured, evidence-based Cyber Threat Intelligence findings.

The Intelligence Layer provides analytical observations with
documented evidence, explicit limitations, reproducibility
metadata, and validation mechanisms.

## Architecture

The Intelligence Layer contains the following components:

1. Intelligence Engine
2. Specialized Finding Generators
3. Evidence Mapping and Enrichment
4. Report Provenance
5. Report Schema Validation
6. Report Consistency Validation
7. Evidence Integrity Validation
8. STIX Source Provenance Validation
9. Integrated Report Validation

The specialized finding generators consume analytical results
through AnalyticsService.

Evidence mapping additionally retrieves documented
actor-technique relationships from SQLite.

The Intelligence Layer does not modify source datasets or
the analytical database during report generation.

## Intelligence Finding Model

Each IntelligenceFinding contains:

- Unique finding identifier
- Finding type
- Title
- Factual summary
- Analytical context
- ATT&CK techniques
- Associated adversary groups
- Quantitative metrics
- Evidence references
- Analytical limitations
- Recommended investigation actions

Enriched findings additionally contain a `traceability` object.

## Supported Finding Types

### Technique Co-occurrence

Identifies ATT&CK techniques documented for the same
adversary groups.

The current analytical methodology selects technique pairs
from different ATT&CK technique families.

Co-occurrence does not establish that techniques were used
together in a specific incident.

Finding identifier prefix: `COOC-`.

### Identity Attack Categories

Groups selected ATT&CK techniques according to the project's
identity attack taxonomy.

Each mapping preserves the classification rationale.

Actor-technique associations are retrieved from documented
SQLite STIX relationships, without generating synthetic
Cartesian products.

Finding identifier prefix: `CAT-`.

### Actor Behavioral Similarity

Identifies similarities between adversary groups based on
documented ATT&CK technique associations.

Similarity does not establish operational collaboration,
shared infrastructure, or common attribution.

Finding identifier prefix: `SIM-`.

## Intelligence Engine

`IntelligenceEngine` coordinates specialized finding generators.

The engine provides:

- `generate_findings()` — generate structured findings
- `build_report()` — construct a report from existing findings
- `generate_report()` — generate findings and construct a report

The enriched reporting workflow generates findings once and
reuses them when constructing the report.

This prevents redundant analytical generation.

## Evidence Mapping and Enrichment

`enrichment.py` attaches STIX evidence traceability to
structured findings.

All three finding types currently support evidence mapping.

The enriched report preserves the original finding fields
and adds a `traceability` object.

### Validated Baseline — 2026-11-13

- Intelligence findings: 28
- Findings with implemented evidence mapping: 28
- Unsupported findings: 0
- Evidence occurrences: 396
- Unique verified STIX relationships: 224

Evidence occurrences may reuse the same STIX relationship
across different findings.

These counts describe the validated project dataset and
default generation parameters. They are not universal
requirements of the platform.

## Report Provenance

`report_provenance.py` collects execution metadata including:

- UTC report generation timestamp
- SHA-256 checksum of the current ATT&CK dataset
- Comparison against the saved source manifest
- SHA-256 checksums of taxonomy reference files
- Git revision and working-tree state
- Database identification and lineage status
- Report generation parameters

A matching dataset checksum demonstrates consistency with
the saved source manifest.

It does not independently establish complete historical
lineage between the source dataset and the SQLite database.

The current database lineage status is `not_recorded`.

## Versioned Report Schema

Enriched intelligence reports use:

- Report version: `1.0`
- JSON Schema version: `1.0.0`
- JSON Schema Draft: 2020-12

Schema location:

`schemas/intelligence-report.schema.json`

The schema describes the required report structure,
finding types, evidence records, traceability information,
and provenance metadata.

## Report Validation

The platform provides four complementary validation layers.

### 1. JSON Schema Validation

`report_validation.py`

Verifies required fields, JSON data types, accepted finding
types, traceability structure, and schema version.

### 2. Report Consistency Validation

`report_consistency.py`

Verifies internal reconciliation of:

- Total findings
- Finding counts by type
- Unique finding identifiers
- Traceability identifiers
- Expected, covered, and missing associations
- Evidence record counts
- Coverage ratios
- Category mapping counts
- Consolidated summary metrics

### 3. Evidence Integrity Validation

`evidence_validation.py`

Checks STIX relationship identifiers, required evidence
content, and consistency of reported associations.

### 4. STIX Source Provenance Validation

`provenance_validation.py`

Compares attached evidence against the supplied original
MITRE ATT&CK STIX bundle, including relationship objects,
actor and technique references, descriptions, and
external references.

## Integrated Report Validation

`integrated_validation.py` combines the four validation
layers into a single audit.

Each check produces an independent result.

A report is approved only when all four checks pass.

Validation errors and execution errors are distinguished.
An omitted or unsuccessful check cannot produce a successful
overall result.

Run the integrated audit with:

```bash
python3 -m identity_threat_intelligence.intelligence.integrated_validation
```

### Validated Test Baseline

As of 2026-11-13:

- Automated tests: 228 passed
- Integrated validation checks: 4 passed
- Integrated validation failures: 0

## Analytical Limitations

Findings describe analytical relationships derived from
documented MITRE ATT&CK information.

They do not independently establish:

- Incident-level technique execution
- Temporal ordering
- Causality
- Adversary collaboration
- Attack frequency or prevalence
- Current organizational exposure
- Organization-specific risk
- Independent reliability of external references

Successful evidence validation establishes consistency with
the supplied source material, not independent verification
of every underlying intelligence claim.

Findings are intended to support further investigation and
analyst interpretation.

## API and Dashboard Integration (V1)

The implemented Streamlit dashboard provides interactive exploration
of intelligence-related analytics through server-side HTTPX requests
to FastAPI. Its four pages cover Intelligence Overview, Threat Actor
Analysis, Technique Correlation, and Identity Attack Categories.

These views present analytical summaries and relationships. They do
not replace the separate enriched intelligence report generation,
evidence validation, or integrated report-validation workflow.

The local dashboard/API integration was verified on December 2, 2026
with 14 full-stack smoke checks and 24 browser checks. Those checks
are not an independent security assessment or a comprehensive
validation of all possible intelligence reports.

See the [Dashboard Installation and User Guide](../dashboard/README.md).

## Planned Improvements

- Automatic reconciliation of report provenance with persistent ingestion history
- Historical database-state verification across ingestion runs
- Stronger reproducibility controls across processing stages
- Expanded API coverage for enriched findings and evidence-backed reports
- Broader end-to-end testing of report generation and validation workflows
- Final analyst-oriented CTI report
- Portfolio documentation and release preparation