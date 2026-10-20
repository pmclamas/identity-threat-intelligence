# Intelligence Layer

## Purpose

Transform analytical results into structured,
evidence-based Cyber Threat Intelligence findings.

## Architecture

The Intelligence Layer consumes results from
the AnalyticsService.

It does not directly access the SQLite database.

## Intelligence Finding Model

Each finding contains:

- Unique identifier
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

## Initial Finding Type

### Technique Co-occurrence

Identifies ATT&CK techniques documented for
the same adversary groups.

Only pairs from different ATT&CK technique
families are included by default.

## Evidence

Initial findings include the identifiers of
the techniques and adversary groups supporting
the analytical result.

Detailed STIX relationship references and
external evidence will be integrated in Step 10.3.

## Limitations

Technique co-occurrence does not establish:

- Execution within the same incident
- Temporal ordering
- Causal relationships
- Attack frequency
- Organization-specific risk

Findings are analytical observations intended
to support further investigation.

They are not automatically validated
operational threat assessments.

## Future Development

- Identity attack category findings
- Actor behavioral similarity findings
- Evidence traceability
- Intelligence reporting
- Quality assurance
