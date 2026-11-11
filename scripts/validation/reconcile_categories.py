# Serve para confirmar se o novo mapper reproduz as métricas do Analytics Engine
# Objectivo é obter "All categories match: True" no final do output
from identity_threat_intelligence.analytics.service import (
    AnalyticsService,
)
from identity_threat_intelligence.intelligence.category_evidence import (
    get_category_evidence,
)

categories = AnalyticsService().get_category_distribution()

print("\nCATEGORY RECONCILIATION")
print("-" * 95)

all_match = True

for category in categories:
    mapping = get_category_evidence(category["category_id"])

    techniques_match = (
        mapping["technique_count"] == category["technique_count"]
    )

    actors_match = (
        mapping["actor_count"] == category["actor_count"]
    )

    all_match = all_match and techniques_match and actors_match

    print(
        f"{category['category_id']:<22} "
        f"techniques={mapping['technique_count']:<3} "
        f"actors={mapping['actor_count']:<3} "
        f"pairs={mapping['expected_associations']:<4} "
        f"techniques_match={str(techniques_match):<5} "
        f"actors_match={str(actors_match):<5}"
    )

print("-" * 95)
print("ALL CATEGORIES MATCH:", all_match)