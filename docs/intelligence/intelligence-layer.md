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

## Unified Intelligence Findings Engine

The Intelligence Layer supports three finding types:

1. Technique co-occurrence
2. Identity attack categories
3. Adversary behavioral similarity

### Architecture

The IntelligenceEngine coordinates specialized
finding generators.

Each generator consumes analytical results through
AnalyticsService.

### Finding Identifiers

- COOC: Technique co-occurrence
- CAT: Identity attack category
- SIM: Adversary behavioral similarity

Finding identifiers are deterministic.

### Interpretation

Findings represent analytical observations derived
from documented ATT&CK relationships.

They do not establish operational collaboration,
incident-level causality, or organization-specific risk.

### Reports

The unified engine generates a JSON report containing
all supported finding types.

### Future Improvements

Step 10.3 will introduce detailed evidence traceability
using STIX relationships and external references.
