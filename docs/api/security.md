
# REST API Security Architecture

## 1. Purpose and Scope

This document describes the security controls, threat model, validation evidence, and residual risks of the Identity Threat Intelligence REST API.

The current implementation is intended for local, controlled development. It is not a production security baseline.

**Original security assessment date:** November 24, 2026
**API scope at original assessment:** 14 documented GET endpoints
**Original automated test baseline:** 532 passing tests
**Status:** Security hardening completed within the defined local V1 scope.

**V1 integration verification (December 2, 2026):** 15 GET endpoints confirmed against the local OpenAPI contract; 799 passing automated tests; 14 full-stack API smoke checks; 24 Streamlit browser checks. These later checks do not constitute a new security assessment or penetration test.

This document distinguishes verified controls from assumptions, unimplemented safeguards, and future deployment requirements.

## 2. Security Objectives

The security objectives of the V1 API are:

1. Prevent malformed ATT&CK identifiers from reaching analytical services.
2. Bound supported numerical query parameters.
3. Protect the analytical SQLite database from modification through read-only connections.
4. Avoid exposing internal filesystem paths through controlled error responses.
5. Maintain consistent HTTP error contracts.
6. Support configurable documentation exposure and logging.
7. Keep the implemented API surface limited and testable.
8. Preserve analytical results and evidence integrity during security refactoring.
These objectives do not imply protection against every attack or failure mode.

## 3. Threat Model

### 3.1 Assets

The primary assets are:

- SQLite CTI database.
- Curated MITRE ATT&CK reference datasets.
- Threat actor and technique relationships.
- STIX evidence records and provenance information.
- Analytical results and intelligence reports.
- Application configuration and operational information.

### 3.2 Trust Boundaries

The primary request boundary is between an HTTP client and the FastAPI application.

Requests pass through:

1. FastAPI routing and parameter validation.
2. API endpoint handlers.
3. AnalyticsService.
4. Analytics modules and required data sources.
5. Read-only SQLite access, where applicable.

HTTP clients are not trusted to supply valid identifiers or numerical parameters.

The Streamlit dashboard runs in a separate Python process. Its HTTPX-based `APIClient` makes server-side requests to FastAPI; the browser interacts with the Streamlit UI rather than issuing direct cross-origin API requests in the current implementation.

The existing datasets are treated as curated project inputs. Their provenance and validation are handled by separate pipeline components.

### 3.3 Threat Scenarios

| Threat | Potential impact | V1 control or limitation |
|---|---|---|
| Malformed ATT&CK identifiers | Invalid analytical requests | Strict identifier patterns |
| Excessive query limits | Unnecessary processing and resource usage | Numeric limits of 1–100 on supported parameters |
| SQL modification through analytical connections | Data integrity loss | SQLite read-only mode and `query_only` |
| Missing data sources | Endpoint failure | Controlled HTTP 503 responses |
| Internal exception disclosure | Exposure of implementation details | Generic HTTP 500 behavior, verified on selected endpoints |
| Unauthorized API access | Unrestricted analytical data retrieval | Authentication not implemented |
| Automated high-volume requests | Resource exhaustion | Rate limiting not implemented |
| Uncontrolled public deployment | Network exposure | Local-only deployment guidance |
| Cross-origin browser requests | Browser access and integration concerns | CORS middleware not configured |

The threat scenarios describe relevant risks, not confirmed exploitation paths.

## 4. Input Validation

### 4.1 ATT&CK Threat Actor Identifiers

Threat actor identifiers must follow:

`^G[0-9]{4}$`

Examples:

- Valid: `G0016`
- Valid format, potentially unknown: `G9999`
- Invalid: `G999999`
- Invalid: `INVALID`

The FastAPI layer rejects malformed identifiers with HTTP 422 before invoking AnalyticsService.

### 4.2 ATT&CK Technique Identifiers

Technique identifiers must follow:

`^T[0-9]{4}(?:\.[0-9]{3})?$`

Examples:

- Valid: `T1078`
- Valid: `T1110.003`
- Valid format, potentially unknown: `T9999`
- Invalid: `T999999`
- Invalid: `T1110.1234`

Validation patterns are defined in `api/validators.py`.

Syntactic validation does not establish that an identifier exists in the dataset.

### 4.3 Query Parameter Limits

Supported ranking and filtering parameters include:

- `limit`
- `min_shared`

Their accepted range is 1–100.

The maximum is centralized through `MAX_QUERY_LIMIT`.

Technique hierarchy filtering uses an explicit set of accepted values:

- `all`
- `exclude_parent_child`
- `different_families`

These limits reduce unsupported or excessive requests but do not replace request rate limiting, execution timeouts, or resource monitoring.

## 5. Read-Only Data Access

### 5.1 SQLite Controls

Analytical and migrated intelligence evidence queries use:

`open_readonly_connection()`

The helper is implemented in `database/readonly.py`.

It provides:

- SQLite URI mode `mode=ro`.
- `PRAGMA query_only = ON`.
- SQLite row access through `sqlite3.Row`.
- Explicit failure for a missing database file.
- Connection closure when the context manager exits.

### 5.2 Validation Evidence

A test using a temporary SQLite database confirmed:

- SELECT operations succeeded.
- `PRAGMA query_only` was enabled.
- An INSERT operation was rejected.
- Database contents remained unchanged.

Additional automated tests cover read-only connection behavior, including connection cleanup.

### 5.3 Architectural Separation

The API does not expose write endpoints for ingestion, migration, or enrichment.

Write-capable connections remain in separate pipeline and persistence components.

The absence of write-oriented HTTP endpoints does not, by itself, prove the absence of all side effects. Read-only database connections provide an independent control for the relevant queries.

## 6. HTTP Error Handling

### 6.1 Controlled Errors

Public error messages and selected exception helpers are defined in:

`api/errors.py`

| HTTP status | Intended use |
|---|---|
| 404 | Unknown entities, where specified by the endpoint |
| 422 | Invalid parameters or rejected comparisons |
| 503 | Required database or data source unavailable |
| 500 | Unexpected application failure |

The API preserves endpoint-specific behavior for unknown but well-formed identifiers.

Some lookup endpoints return an empty list rather than HTTP 404.

The identity category technique-mapping endpoint returns HTTP 200 with an empty mapping list for a known category with no techniques, HTTP 404 for an unknown valid category ID, HTTP 422 for invalid identifiers, and HTTP 503 when required data is unavailable.

### 6.2 Information Disclosure

Controlled HTTP 503 responses use generic messages:

- `Analytics database unavailable`
- `Analytics data source unavailable`

Tests with simulated internal paths confirmed that these paths were not included in the tested HTTP responses.

Unexpected RuntimeError exceptions were simulated against three endpoints:

- Analytics overview.
- Actor similarity.
- Technique co-occurrence.

Each returned HTTP 500 without exposing the injected internal marker or traceback in the response body.

This evidence applies to the tested application configuration and scenarios. It does not establish universal protection against all possible exception or logging disclosures.

### 6.3 Operational Logging

The API uses the logger:

`identity_threat_intelligence.api`

It supports configurable levels and writes to standard error.

The logging configuration does not modify the root logger and avoids duplicate managed handlers.

The implementation does not currently provide comprehensive sensitive-field redaction, request correlation, structured JSON logging, or centralized log retention.

## 7. HTTP API Exposure

### 7.1 Methods

The local OpenAPI audit on December 2, 2026 identified **15 GET operations**: **1 Health, 7 Analytics, 4 Threat Actors, and 3 ATT&CK Techniques**. FastAPI documentation routes are managed separately.

Tests confirmed that POST and DELETE requests to `/health` return HTTP 405.

The internal API router representation and OpenAPI documentation are distinct; the audit did not establish a complete runtime inventory of every possible HTTP method across all server configurations.

### 7.2 Documentation Availability

The API supports:

`ITI_API_DOCS_ENABLED`

When disabled, the following routes return HTTP 404:

- `/docs`
- `/redoc`
- `/openapi.json`

Application endpoints remain operational.

Disabling documentation reduces exposure of the generated API specification. It does not authenticate or otherwise restrict analytical endpoints.

### 7.3 CORS

CORS middleware is not configured in V1.

A baseline inspection found no `Access-Control-Allow-Origin` response header and an HTTP 405 response to a tested preflight OPTIONS request.

The implemented Streamlit dashboard communicates with FastAPI through server-side Python HTTPX requests. The local integration passed full-stack API and browser validation on December 2, 2026. The current request path does not require cross-origin browser access to FastAPI.

CORS is a browser security mechanism, not an authentication or authorization control.

### 7.4 Network Binding

Local development instructions use:

`127.0.0.1:8000`

Binding to the loopback interface reduces network exposure when the server is started using the documented command.

The API itself does not enforce this binding. Network configuration belongs to the ASGI server and deployment environment.

## 8. Configuration Security

Configuration is implemented through an immutable `APISettings` dataclass.

Supported environment variables:

| Variable | Default |
|---|---|
| `ITI_API_LOG_LEVEL` | `INFO` |
| `ITI_API_DOCS_ENABLED` | `true` |

Unexpected values are rejected by configuration validation.

Application settings can also be supplied directly to `create_app()` during testing.

No secrets-management system is implemented as part of the current API configuration.

## 9. Security Testing Evidence

The project uses pytest and FastAPI TestClient.

Security-related tests cover:

- Invalid ATT&CK identifiers.
- Query parameter bounds.
- OpenAPI validation contracts.
- Controlled HTTP 404, 422, and 503 responses.
- Selected information disclosure scenarios.
- Configuration and logging behavior.
- SQLite read-only access.
- Service dependency isolation.

The complete project test suite reported 532 passing tests on November 24, 2026.

On December 2, 2026, the completed dashboard integration had 799 passing automated tests, 14 full-stack API smoke checks, and 24 browser checks. These results validate tested behavior and integration, not production security readiness.

This is a regression-testing baseline, not a penetration-test result or independent security certification.

## 10. Residual Risks

| Risk | Status | Required future action |
|---|---|---|
| No authentication | Unmitigated for public deployment | Select an authentication mechanism |
| No authorization | Unmitigated for multi-user access | Define access-control requirements |
| No rate limiting | Unmitigated | Add deployment-appropriate request limits |
| No production HTTPS configuration | Not implemented | Configure TLS and deployment controls |
| No trusted-host restriction | Not configured | Evaluate for target deployment |
| No structured request audit trail | Not implemented | Define observability requirements |
| No comprehensive sensitive-data log redaction | Not implemented | Review logging before production |
| No dependency vulnerability scanning evidence | Not established by this audit | Add a dependency review and scanning workflow |
| No resource-exhaustion testing | Not established by existing checks | Add load and resilience testing |

These risks must be reassessed when the deployment model changes.

## 11. Deployment Security Requirements

Before exposing the API outside a controlled local environment:

1. Define intended users and data sensitivity.
2. Implement authentication and authorization where required.
3. Enforce HTTPS through an appropriate deployment architecture.
4. Restrict network and host access.
5. Evaluate rate limiting and request timeouts.
6. Review dependency vulnerabilities and patch management.
7. Introduce deployment-appropriate operational logging.
8. Prevent disclosure of credentials and sensitive information in logs.
9. Establish backup, recovery, and monitoring procedures.
10. Perform a deployment-specific security assessment.

A successful local test suite is not sufficient evidence of production readiness.

## 12. Security Decisions

### SEC-001 — Read-Only Analytical API

**Decision:** Preserve GET-only analytical endpoints and centralized SQLite read-only connections.

**Rationale:** Separate analytical consumption from database mutation.

### SEC-002 — Strict ATT&CK Identifier Validation

**Decision:** Validate actor, technique, and sub-technique formats at the HTTP boundary.

**Rationale:** Reject malformed requests early and maintain predictable API contracts.

### SEC-003 — Controlled Public Errors

**Decision:** Use generic public error messages for known operational failures.

**Rationale:** Reduce unintended disclosure of internal implementation details.

### SEC-004 — Configurable Documentation

**Decision:** Keep documentation enabled by default for local development, with an option to disable it.

**Rationale:** Preserve developer usability while allowing reduced documentation exposure.

### SEC-005 — No CORS Middleware in Local V1

**Decision:** Do not configure CORS middleware for the implemented server-side Streamlit-to-FastAPI integration in local V1.

**Rationale:** The Streamlit Python process makes HTTPX requests; the current workflow does not require browser cross-origin access to FastAPI. Reassess CORS if a direct browser-side API client is added.

### SEC-006 — No Public Deployment in Current Scope

**Decision:** Treat the API as a local development component until further security controls are implemented.

**Rationale:** Authentication, rate limiting, and production deployment controls remain incomplete.

## 13. Related Documentation

- [REST API Reference](README.md)
- [REST API Architecture](architecture.md)
- [System Architecture](../architecture/system-architecture.md)
- [Analytics Engine](../architecture/analytics-engine.md)
- [Data Model](../architecture/data-model.md)
- [Evidence Traceability](../intelligence/evidence-traceability.md)
