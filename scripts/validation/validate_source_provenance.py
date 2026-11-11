"""Cross-check attached evidence with the original Enterprise ATT&CK STIX bundle."""
from identity_threat_intelligence.ingestion.mitre_attack import INPUT_FILE, load_attack_data
from identity_threat_intelligence.intelligence.enrichment import generate_enriched_report
from identity_threat_intelligence.intelligence.provenance_validation import validate_source_provenance

def main():
    result = validate_source_provenance(generate_enriched_report(), load_attack_data(INPUT_FILE))
    for key, value in result.items():
        if key != 'issues':
            print(f'{key}: {value}')
    for issue in result['issues'][:10]:
        print('ISSUE:', issue)
    if not result['checked_evidence_occurrences']:
        raise SystemExit('INCONCLUSIVE: no evidence records')
    if result['failed_evidence_occurrences']:
        raise SystemExit('FAILED: source provenance mismatch')

if __name__ == '__main__':
    main()
