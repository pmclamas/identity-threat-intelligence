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

## Interactive Analytics (V1)

The following capabilities are implemented through the analytics
service, FastAPI, and the Streamlit dashboard:

- Threat actor similarity and shared technique exploration
- Technique co-occurrence with ATT&CK hierarchy-aware filtering
- Identity attack taxonomy exploration and category-to-technique mappings
- Interactive rankings and analyst-oriented visualizations

The dashboard uses a server-side HTTPX-based `APIClient` to request
read-only analytical results from FastAPI. It does not duplicate
analytical computations.

See the [Dashboard Installation and User Guide](../dashboard/README.md)
for installation, configuration, and usage.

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

## Technique Co-occurrence Analysis

The platform identifies identity-related ATT&CK techniques
documented for the same adversary groups.

### Capabilities

- Technique-to-actor association sets
- Shared actor identification between two techniques
- Technique pair co-occurrence rankings
- Support calculation
- Jaccard similarity calculation
- JSON report generation

### Methodology

Co-occurrence counts distinct adversary groups associated
with both selected techniques.

Support is calculated as:

Shared actors / Total actors with selected technique associations

Jaccard similarity is calculated as:

Shared actors / Actors associated with either technique

### Interpretation

Co-occurrence identifies overlapping documented
group-technique associations.

It does not establish:

- Technique execution in the same incident
- Temporal ordering
- Causal relationships
- Attack chains
- Organization-specific risk

Parent techniques and subtechniques are currently
treated as separate identifiers.

Results may be influenced by differences in
ATT&CK documentation coverage.

## Hierarchy-Aware Co-occurrence Analysis

The platform supports three ATT&CK hierarchy modes:

- `all`: Include all technique pairs.
- `exclude_parent_child`: Exclude parent-subtechnique pairs.
- `different_families`: Include only pairs from distinct ATT&CK families.

### Purpose

ATT&CK parent techniques and subtechniques may appear
together in documented adversary behavior.

This can influence co-occurrence rankings.

Hierarchy-aware filtering allows analysts to distinguish
relationships within the same technique family from
associations between different technique families.

### Methodological Considerations

The `all` mode includes eligible pairs without hierarchy filtering.
The analytics service defaults to `different_families` for ranked
co-occurrence responses.

Filtering does not modify source data or STIX relationships.

Technique hierarchy is inferred from ATT&CK identifiers.

Different-family co-occurrence does not establish
temporal sequence, causality, or use within the same incident.

## Analytics Service Layer

The Analytics Engine provides a centralized service interface
through `AnalyticsService`.

### Responsibilities

- Expose overview analytics
- Retrieve adversary group profiles
- Rank adversary groups and techniques
- Compare adversary behavior
- Retrieve shared techniques
- Analyze identity attack categories
- Calculate technique co-occurrence
- Apply ATT&CK hierarchy filters
- Generate consolidated analytics reports

### Architecture

The service layer delegates analytical calculations to
specialized modules.

It does not reimplement statistical algorithms.

This separation reduces coupling between the analytics
implementation and future presentation interfaces.

### API Integration

The analytics service is integrated with the FastAPI REST API.

FastAPI routers handle HTTP request validation, dependency injection,
response models, and status codes.

The analytics service remains independent of HTTP-specific concerns.

The local OpenAPI contract exposes 15 GET operations: one health
endpoint and 14 versioned analytical endpoints covering overview
metrics, threat actor analysis, identity categories, category-specific
technique mappings, and MITRE ATT&CK technique relationships.

The Streamlit dashboard uses its HTTPX-based `APIClient` to query
FastAPI. FastAPI owns HTTP validation and response contracts, while
`AnalyticsService` remains independent of presentation concerns.

For implementation details, see
[REST API Architecture](../api/architecture.md).

### Default Hierarchy Policy

The service defaults to `different_families` when retrieving
ranked technique co-occurrences.

Other hierarchy modes remain available.

### Error Handling

The service validates basic input parameters.

Invalid limits, empty identifiers, and unsupported hierarchy
modes raise `ValueError`.

The implemented FastAPI endpoints translate applicable service
validation errors into appropriate HTTP responses.

Malformed request parameters are rejected by FastAPI validation,
while endpoint-specific service errors are handled through
controlled HTTP exceptions.
