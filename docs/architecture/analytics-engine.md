# Identity Threat Intelligence Analytics Engine

## Overview

The Analytics Engine provides analytical capabilities
over documented MITRE ATT&CK identity-related
group-technique relationships.

## Data Sources

The engine queries the local SQLite database.

Primary source:

MITRE ATT&CK Enterprise STIX 2.1.

## Core Components

### metrics.py

Provides aggregated dataset metrics:

- Total identity techniques
- Total ATT&CK threat actors
- Total STIX relationships
- Distinct actor-technique pairs
- Technique coverage
- Actor coverage
- Average distinct techniques per actor

### engine.py

Provides:

- Technique rankings
- Threat actor rankings
- Threat actor profiles
- JSON analytics reports

## Analytical Methodology

Technique rankings count distinct ATT&CK groups
associated with each selected technique.

Threat actor rankings count distinct selected
identity techniques documented for each group.

Multiple STIX relationships involving the same
actor-technique pair are counted once in rankings.

## Interpretation

The rankings measure documented behavioral coverage
within the selected ATT&CK dataset.

They do not measure:

- Real-world attack frequency
- Threat actor capability
- Operational activity
- Probability of compromise
- Organization-specific risk

## Data Access

Analytics functions use read-only SQLite connections.

## Output

The engine generates JSON-serializable reports.

Example execution:

python -m identity_threat_intelligence.analytics.engine

## Future Development

Planned capabilities include:

- Behavioral similarity analysis
- Shared technique identification
- Identity attack pattern analysis
- REST API integration
- Interactive dashboard

## Shared Technique Analysis

The platform supports shared identity technique analysis
based on documented MITRE ATT&CK group-technique relationships.

### Capabilities

- Technique distribution across distinct adversary groups
- Actor lookup by ATT&CK technique
- Shared technique identification between two groups
- Identification of single-actor technique associations
- JSON report generation

### Methodology

Actor counts use distinct group identifiers.

Multiple STIX relationships involving the same
actor-technique pair are counted once.

Techniques without documented actor associations
remain visible in the distribution.

### Limitations

Single-actor associations do not imply that a technique
is exclusive to a specific adversary.

Technique distribution reflects ATT&CK documentation,
not real-world attack frequency.

Parent techniques and subtechniques are currently
treated as separate identifiers.
