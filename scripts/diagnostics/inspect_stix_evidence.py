"""Inspect the first attached evidence record against its source relationship."""
from identity_threat_intelligence.ingestion.mitre_attack import INPUT_FILE, load_attack_data
from identity_threat_intelligence.intelligence.enrichment import generate_enriched_report

def main():
    bundle = load_attack_data(INPUT_FILE)
    finding = next(f for f in generate_enriched_report()['findings'] if f['traceability']['mapping_status'] == 'completed' and f['traceability']['evidence_records'])
    record = finding['traceability']['evidence_records'][0]
    original = next(o for o in bundle['objects'] if o.get('id') == record['relationship_stix_id'])
    print('Evidence fields:', sorted(record))
    print('Actor fields:', sorted(record['actor']))
    print('Technique fields:', sorted(record['technique']))
    print('Original STIX fields:', sorted(original))
    for key in ('id', 'relationship_type', 'source_ref', 'target_ref', 'revoked', 'x_mitre_deprecated'):
        print(f'{key}: {original.get(key)}')
    print('Description matches:', record['description'] == original.get('description'))
    print('References match:', record['external_references'] == original.get('external_references', []))

if __name__ == '__main__':
    main()
