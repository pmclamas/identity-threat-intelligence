"""Inspect evidence coverage for one documented pair and a co-occurrence finding."""
from identity_threat_intelligence.intelligence.evidence_mapping import map_actor_technique_evidence, map_finding_evidence
from identity_threat_intelligence.intelligence.findings import generate_cooccurrence_findings

def display(label, result):
    print('\n' + label)
    for field in ('expected_associations', 'covered_associations', 'missing_associations', 'coverage_ratio'):
        print(f'{field}: {result[field]}')
    print('evidence_records:', len(result['evidence_records']))
    print('missing_pairs:', result['missing_pairs'])

def main():
    display('Known pair G0038 / T1555', map_actor_technique_evidence(['G0038'], ['T1555']))
    finding = generate_cooccurrence_findings(limit=1)[0]
    display(finding.finding_id, map_finding_evidence(finding))

if __name__ == '__main__':
    main()
