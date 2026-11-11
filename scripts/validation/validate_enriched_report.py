"""Inspect totals and traceability coverage in the enriched report."""
from identity_threat_intelligence.intelligence.enrichment import generate_enriched_report

def main():
    report = generate_enriched_report()
    assert report['total_findings'] == len(report['findings'])
    print('Total findings:', report['total_findings'])
    for key, value in report['traceability_summary'].items():
        print(f'{key}: {value}')
    print('Finding counts:', report['finding_counts'])

if __name__ == '__main__':
    main()
