# CTI Data Model

## Core Entities

### Threat Actor

Represents a known adversary or threat group.

### Technique

Represents a MITRE ATT&CK technique or sub-technique.

### Campaign

Represents a known adversary campaign or operation.

### Report

Represents a public threat intelligence report.

### IOC

Represents an Indicator of Compromise.

## Relationships

Threat Actor -> Technique
Threat Actor -> Campaign
Campaign -> Technique
Campaign -> Report
Report -> IOC

## Initial Identity Attack Focus

The first implementation will focus on:

- Valid Accounts
- Password Spraying
- Brute Force
- Credentials from Password Stores
- Phishing for Credentials

## Database Implementation

The initial database engine is SQLite.

### Implemented Tables

- techniques
- threat_actors
- campaigns
- reports
- iocs
- actor_techniques
- campaign_techniques
- actor_campaigns
- report_campaigns
- report_iocs

### Initial Data Source

MITRE ATT&CK Enterprise STIX data.

### Initial Import

The first import populates the techniques table using
the normalized identity-related techniques CSV generated
by the ingestion module.

### Data Integrity

- Primary keys identify records.
- Unique constraints prevent duplicate entity identifiers.
- Foreign keys enforce referential integrity.
- Parameterized SQL statements are used for data insertion.

### Current Limitations

- Threat actors, campaigns, reports and IOCs are not yet populated.
- Relationships require supporting intelligence sources.
- Source provenance and confidence scoring need further development.
