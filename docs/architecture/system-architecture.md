# System Architecture

## Overview

The Identity Threat Intelligence Analytics Platform is designed
to collect, normalize, correlate and analyze cyber threat
intelligence related to identity-based attacks.

## Architecture

The initial architecture consists of the following layers:

1. CTI Sources
2. Ingestion
3. Normalization
4. CTI Database
5. Analytics
6. Search and Correlation
7. Intelligence Output

## Initial Technology Stack

- Python
- SQLite
- Pandas
- MITRE ATT&CK
- FastAPI
- Streamlit

## Design Principles

- Modular ingestion
- Source-independent data model
- Normalized CTI entities
- Explicit relationships between entities
- Reproducible analysis
- Analyst-oriented outputs

## Initial CTI Focus

The project initially focuses on identity-related attacks,
including:

- Valid Accounts
- Password Spraying
- Brute Force
- Credentials from Password Stores
- Phishing for Credentials
