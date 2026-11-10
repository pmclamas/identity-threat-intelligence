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

## Future Development

- Evidence coverage validation
- Evidence mapping to intelligence findings
- STIX relationship provenance
- Dataset version tracking
- External reference quality assessment

## Evidence Mapping

The Evidence Mapper associates intelligence findings
with documented MITRE ATT&CK STIX relationships.

### Supported Finding Types

- Technique co-occurrence
- Actor behavioral similarity

Identity category findings will require additional
mapping logic because the current category analytics
return aggregated counts without individual identifiers.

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

Identity category findings currently return an explicit
`not_supported` mapping status.

### Traceability Metrics

- Expected associations
- Covered associations
- Missing associations
- Evidence record count
- Coverage ratio

Coverage is calculated only for supported finding types.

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

### Validated Baseline

- Evidence occurrences: 154
- Verified occurrences: 154
- Unique verified STIX relationships: 97
- Failed occurrences: 0
- Verification ratio: 1.0

These results apply to the 20 currently supported
intelligence findings.

The eight identity-category findings are not yet covered.

### Limitations

Source provenance validation establishes consistency
with the supplied STIX bundle.

It does not independently verify the accessibility,
reliability, or factual correctness of external citations.

A successful validation does not imply analytical
confidence, threat severity, or organizational risk.