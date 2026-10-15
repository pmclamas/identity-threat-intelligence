# Threat Intelligence Enrichment

## Overview

The Identity Threat Intelligence Analytics Platform enriches
a curated dataset of identity-related MITRE ATT&CK techniques
with documented adversary group relationships.

## Data Source

MITRE ATT&CK Enterprise STIX 2.1.

## Enrichment Process

1. Load the ATT&CK Enterprise STIX bundle.
2. Extract active intrusion sets.
3. Extract active relationships of type `uses`.
4. Match relationships against selected identity techniques.
5. Identify relevant adversary groups.
6. Store groups and relationships in SQLite.
7. Preserve relationship descriptions and external references.
8. Validate referential integrity.

## Database Entities

### threat_actors

Stores adversary group metadata:

- ATT&CK group ID
- STIX identifier
- Name
- Description
- Aliases
- Source

### mitre_actor_technique_relationships

Stores documented group-to-technique relationships:

- Threat actor identifier
- Technique identifier
- STIX relationship identifier
- Description
- External references
- Source

## Data Quality

The platform measures:

- Total documented relationships
- Relationships with external references
- Relationships without external references
- Relationships containing reference URLs
- Reference coverage percentage

## Analytical Capabilities

The initial analytics layer supports:

- Ranking groups by distinct documented identity techniques
- Ranking techniques by distinct associated groups

## Limitations

ATT&CK group-technique relationships describe documented
adversary behavior.

They do not establish:

- Current operational activity
- Attack frequency
- Probability of compromise
- Threat actor attribution in a specific incident
- Organization-specific risk

The number of documented techniques is not a direct
measure of adversary capability or threat severity.

The platform currently uses a curated subset of
29 identity-related techniques.

Enrichment is incremental. Relationships removed from
future ATT&CK releases are not automatically deleted.

External reference coverage measures documentation
availability, not intelligence confidence.
