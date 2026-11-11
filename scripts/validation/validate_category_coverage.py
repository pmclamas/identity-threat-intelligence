"""Check that the selected ATT&CK techniques are classified."""
from identity_threat_intelligence.analytics.identity_categories import validate_category_coverage

def main():
    result = validate_category_coverage()
    for key, value in result.items():
        print(f'{key}: {value}')
    if not result['valid']:
        raise SystemExit('Taxonomy coverage is incomplete')

if __name__ == '__main__':
    main()
