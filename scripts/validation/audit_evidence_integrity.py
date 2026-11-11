"""Run the current evidence-integrity audit."""
from identity_threat_intelligence.intelligence.enrichment import generate_enriched_report
from identity_threat_intelligence.intelligence.evidence_validation import validate_evidence_integrity

def main():
    audit = validate_evidence_integrity(generate_enriched_report())
    for key, value in audit.items():
        print(f'{key}: {value}')
    for field in ('missing_stix_id_count', 'invalid_stix_id_count', 'mismatched_association_count'):
        if audit[field]:
            raise SystemExit(f'FAILED: {field}={audit[field]}')

if __name__ == '__main__':
    main()
