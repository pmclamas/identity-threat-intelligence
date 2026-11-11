"""Inspect category definitions and technique-category mappings."""
from identity_threat_intelligence.analytics.identity_categories import load_categories, load_technique_categories

def main():
    categories = load_categories()
    mappings = load_technique_categories()
    print('Categories:', len(categories))
    print('Technique-category mappings:', len(mappings))
    print('Example category:', next(iter(categories.values()), None))
    print('Example mapping:', next(iter(mappings), None))

if __name__ == '__main__':
    main()
