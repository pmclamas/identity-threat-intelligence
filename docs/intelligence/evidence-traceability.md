# Evidence & Traceability

## Purpose

Provide traceable evidence for analytical findings
derived from MITRE ATT&CK group-technique relationships.

## Evidence Source

The primary evidence source is the SQLite table:

`mitre_actor_technique_relationships`

This table contains:

- Internal relationship identifiers
- STIX relationship identifiers
- Actor and technique references
- Relationship descriptions
- External references
- Source information

## Evidence Extraction

The Evidence Engine retrieves documented
actor-technique relationships using ATT&CK IDs.

The extraction process joins:

- threat_actors
- mitre_actor_technique_relationships
- techniques

## External References

External references are stored as JSON text
and parsed into structured Python dictionaries.

References are preserved for subsequent
verification and investigation.

## Limitations

A documented ATT&CK relationship does not establish:

- Current adversary activity
- Incident-level technique execution
- Temporal ordering
- Organizational exposure
- Confirmed operational risk

## Planned Improvements

- Embed dataset checksums, code revision, taxonomy version and execution parameters in report metadata (AR-04).
- Establish and validate a versioned report schema (AR-04).
- Define snapshot-consistent generation and source-refresh reconciliation (AR-04/AR-05).
- Assess external citation accessibility and claim support separately from STIX provenance.

## Evidence Mapping

The Evidence Mapper associates intelligence findings
with documented MITRE ATT&CK STIX relationships.

### Supported Finding Types

- Technique co-occurrence
- Actor behavioral similarity
- Identity attack categories (using taxonomy membership and actual documented pairs)

For category findings, evidence is retrieved from documented actor-technique
relationships associated with category-member techniques. A Cartesian product
between all category actors and techniques is **not** used.

### Association Coverage

Evidence coverage is calculated as:

Covered Associations / Expected Associations

This metric measures the availability of supporting
relationship records.

It does not represent analytical confidence,
source reliability, or threat severity.

### Missing Evidence

Associations without matching relationship records
are explicitly reported.

The system does not generate synthetic evidence
to replace missing records.

### Multiple Evidence Records

A single actor-technique association may have
multiple documented STIX relationships.

The mapper preserves all matching records.

## Intelligence Finding Enrichment

The enrichment module attaches traceability information
to structured intelligence findings.

Supported finding types:

- Technique co-occurrence
- Actor behavioral similarity
- Identity attack categories

All 28 current findings have an implemented evidence mapping. A completed
mapping does not mean that the category has supporting associations:
`IDENTITY_DISCOVERY` has none, and its individual coverage ratio is `null`.

### Traceability Metrics

- Expected associations
- Covered associations
- Missing associations
- Evidence record count
- Coverage ratio

The report-wide coverage ratio is calculated across expected documented
actor-technique association **occurrences** for findings with implemented
mapping; findings with zero associations contribute no pairs. It is not an
independent measure of dataset completeness, citation quality or confidence.

### Evidence Preservation

Enrichment preserves the original finding fields and
attaches evidence under the `traceability` key.

The original finding object is not modified.

### Output

`reports/intelligence/enriched_intelligence_findings.json`

### Limitations

Evidence coverage measures the availability of matching
STIX relationship records.

It does not measure analytical confidence, source quality,
threat severity, or organizational risk.

The same STIX relationship may support multiple findings.

## STIX Evidence Provenance Validation

The platform validates intelligence evidence against the
original MITRE ATT&CK Enterprise STIX bundle.

### Identifier Validation

STIX relationship identifiers are checked for canonical
UUID structure and the expected `relationship--` prefix.

### Source Provenance

Each attached evidence record is validated against the
original STIX relationship object.

Validation checks include:

- Relationship existence and object type
- `relationship_type = uses`
- Revocation and deprecation status
- Actor STIX source reference
- Actor ATT&CK identifier
- Technique STIX target reference
- Technique ATT&CK identifier
- Evidence description consistency
- External reference consistency

### Current Validated Baseline — 2026-11-11 (AR-03)

- Intelligence findings: 28 (10 co-occurrence, 10 actor similarity, 8 categories)
- Findings with implemented mapping: 28
- Evidence occurrences checked against the supplied bundle: 396
- Verified evidence occurrences: 396
- Unique verified STIX relationships: 224
- Failed evidence occurrences: 0
- Verification ratio over checked occurrences: 1.0
- Findings with no documented associations: 1 (`IDENTITY_DISCOVERY`)

The previous AR-02 baseline covered only 20 findings: 154 evidence
occurrences and 97 unique relationships. Those counts are historical,
not the current report-wide totals.

### Limitations

Source provenance validation establishes consistency
with the supplied STIX bundle.

It does not independently verify the accessibility,
reliability, or factual correctness of external citations.

A successful validation does not imply analytical
confidence, threat severity, or organizational risk.


## Identity Category Evidence Mapping

The platform provides evidence traceability for all eight
project-defined identity attack categories.

### Methodology

Category membership is derived from:

- `data/reference/identity_attack_categories.csv`
- `data/reference/identity_technique_categories.csv`

Each technique-category mapping preserves its classification
rationale.

Actor-technique associations are retrieved exclusively from
documented MITRE ATT&CK relationships stored in SQLite.

A Cartesian product of actors and techniques is not used.

### Validated Results

- Intelligence findings: 28
- Findings with implemented evidence mapping: 28
- Unsupported findings: 0
- Evidence occurrences: 396
- Unique STIX relationships: 224
- Missing associations among expected documented pairs: 0
- Source provenance validation failures: 0
- Categories reconciled with Analytics Engine: 8/8
- Taxonomy mappings verified: 35/35

### Empty Categories

`IDENTITY_DISCOVERY` currently has zero selected techniques
and zero documented associations.

Its mapping is implemented, but its coverage ratio is null.

This does not establish that adversaries do not perform
identity discovery activities.

### Evidence Interpretation

The 396 evidence occurrences include relationships reused
across multiple intelligence findings.

The 224 distinct STIX relationships do not represent
224 observed attacks or incidents.

Evidence coverage measures retrieval of the associations selected by the
current methodology. Source provenance validation separately checks attached
records against the supplied STIX bundle. Neither metric establishes
completeness of ATT&CK coverage, threat prevalence, analytical confidence,
or organizational risk.

### Validation

The following validation scripts are available:

- `scripts/validation/reconcile_categories.py`
- `scripts/validation/validate_all_findings_mapping.py`
- `scripts/validation/validate_category_taxonomy_traceability.py`
- `scripts/validation/validate_source_provenance.py`

Automated regression tests are maintained under `tests/`.