# Analytics Engine Validation

## Purpose

Validate the correctness and consistency of the
Identity Threat Intelligence Analytics Engine.

## Validation Strategy

The project uses three complementary validation approaches.

### 1. Integration Testing

Analytics modules are tested against the local
MITRE ATT&CK SQLite database.

These tests verify that the modules can retrieve
and process the imported threat intelligence data.

### 2. Cross-Validation

Selected analytical results are calculated using
independent SQL queries and Python set operations.

The results are compared to detect inconsistencies.

### 3. Synthetic Dataset Testing

A controlled dataset containing four fictional
adversary groups and four ATT&CK techniques is used.

Expected results are calculated manually.

The synthetic tests verify:

- Technique co-occurrence counts
- Support calculations
- Jaccard similarity
- Disjoint technique sets
- Actor similarity
- Ranking behavior
- Hierarchy filtering
- Minimum shared association filtering

## Mathematical Definitions

### Jaccard Similarity

J(A, B) = |A intersection B| / |A union B|

### Technique Co-occurrence

Number of distinct adversary groups associated
with both techniques.

### Support

Number of shared adversary groups divided by
the number of distinct groups with at least
one selected technique association.

## Limitations

Synthetic tests validate selected mathematical
properties and known scenarios.

They do not prove that every possible input
or edge case has been tested.

Integration tests depend on the version and
coverage of the imported ATT&CK dataset.

Documented ATT&CK relationships do not establish
attack frequency, temporal sequence, or causality.
