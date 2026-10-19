# Identity Attack Taxonomy

## Purpose

The Identity Threat Intelligence Analytics Platform uses
a project-defined taxonomy to classify identity-related
MITRE ATT&CK techniques.

## Methodology

Technique classifications are manually curated.

Each mapping includes:

- MITRE ATT&CK technique identifier
- Identity attack category
- Technical rationale

A technique may belong to multiple categories.

## Categories

- Credential Attacks
- Credential Theft
- Account Abuse
- Account Creation
- Token and Session Abuse
- Permission Manipulation
- MFA Abuse
- Identity Discovery

## Validation

The classification process verifies:

- All selected techniques are classified
- Category identifiers are valid
- Duplicate mappings are rejected
- Every mapping includes a rationale

## Analytical Interpretation

Category actor counts represent distinct ATT&CK groups
associated with at least one technique in the category.

A group may appear in multiple categories.

The taxonomy is not an official MITRE ATT&CK classification.

## Limitations

The classification reflects project-defined analytical
decisions.

Technique descriptions and ATT&CK classifications may
change between dataset releases.

Parent techniques and subtechniques are currently
treated as separate entries.

The taxonomy does not measure attack frequency,
threat severity, or organization-specific risk.
