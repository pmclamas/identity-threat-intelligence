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
