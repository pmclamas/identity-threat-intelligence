# Identity Technique Selection Methodology

## Objective

Identify MITRE ATT&CK Enterprise techniques relevant to
identity-based attacks and identity security.

## Scope

The dataset focuses on adversary behaviors involving:

1. Authentication mechanisms
2. Credential theft and abuse
3. Account compromise
4. Account manipulation
5. Session and token abuse
6. Multifactor authentication attacks
7. Cloud identity abuse
8. Identity-related privilege escalation

## Inclusion Criteria

A technique is eligible when its documented behavior
directly involves at least one of the following:

- Authentication
- Accounts or digital identities
- Credentials or authentication material
- Access tokens or sessions
- Identity-related permissions or privileges
- Identity and access management mechanisms

## Exclusion Criteria

Techniques are excluded when:

- They fall outside the defined identity security scope.
- They are revoked or deprecated.
- They are not present in the selected ATT&CK Enterprise dataset.
- Their inclusion cannot be justified by documented behavior.

## Selection Process

The project maintains a curated selection catalog:

data/reference/identity_technique_selection.csv

Each selected technique must have:

- A valid ATT&CK technique ID
- A project-defined category
- A documented selection rationale

The ingestion pipeline validates selected IDs against
the locally available MITRE ATT&CK dataset.

## Current Coverage

The initial catalog contains 29 selected techniques
and subtechniques.

This is a curated subset, not an exhaustive representation
of all identity-related ATT&CK techniques.

## Classification

Project-defined categories support subsequent analytics.

They must not be confused with official MITRE ATT&CK
tactics, techniques, or data sources.

## Maintenance

The selection catalog should be reviewed when the
underlying MITRE ATT&CK dataset is updated.

New entries require a documented rationale.

Existing entries must be reviewed if their ATT&CK status,
description, or classification changes.
