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
