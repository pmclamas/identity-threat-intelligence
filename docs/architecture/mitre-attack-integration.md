# MITRE ATT&CK Integration

## Source

- Publisher: MITRE
- Repository: https://github.com/mitre-attack/attack-stix-data
- Dataset: Enterprise ATT&CK
- Format: STIX 2.1 JSON

## Purpose

Provide a structured knowledge base of adversary techniques
for the Identity Threat Intelligence Analytics Platform.

## Initial Scope

The initial extraction selects a curated set of techniques
related to identity and credential abuse.

## Processing

1. Load the original STIX JSON bundle.
2. Identify ATT&CK attack-pattern objects.
3. Exclude revoked and deprecated techniques.
4. Extract ATT&CK identifiers and relevant metadata.
5. Export normalized records to CSV.

## Limitations

- The initial selection is curated, not exhaustive.
- Technique inclusion does not prove use in a specific incident.
- Threat actor and campaign associations require separate analysis.
- Dataset versions and retrieval dates should be recorded
  for reproducible analysis.

## License and Attribution

Review the source repository's license and attribution
requirements before redistributing source data.
