
# REST API Architecture

## 1. Purpose and Scope

The Identity Threat Intelligence REST API provides read-only HTTP access to the platform's identity-focused Cyber Threat Intelligence analytics.

It exposes threat actor profiles, MITRE ATT&CK technique relationships, identity attack categories, analytical rankings, and correlation results.

The API is built with FastAPI and uses the existing AnalyticsService instead of duplicating analytical logic inside HTTP endpoints.

**Implementation status (December 2026):** FastAPI and Streamlit dashboard implemented and validated for local V1 use.

**Validated baseline:** 15 GET endpoints (including `/health`) verified on December 4, 2026; 799 automated tests passed in the last full regression on December 2, 2026.

## 2. High-Level Architecture

```text
                 API Client
            (Swagger UI / curl /
              Streamlit APIClient)
                      |
                      | HTTP GET
                      v
             +-------------------+
             | FastAPI REST API  |
             | api/main.py       |
             +-------------------+
                      |
                      v
             +-------------------+
             | API Routers       |
             | health            |
             | analytics         |
             | actors            |
             | techniques        |
             +-------------------+
                      |
               Input validation
               Response schemas
               HTTP error mapping
                      |
                      v
             +-------------------+
             | AnalyticsService  |
             | analytics/service |
             +-------------------+
                      |
                      v
             +-------------------+
             | Analytics Layer   |
             | Metrics, queries, |
             | similarity,       |
             | co-occurrence,    |
             | identity taxonomy |
             +-------------------+
                      |
                      v
             +-------------------+
             | Data Access Layer |
             | SQLite read-only  |
             +-------------------+
                      |
                      v
             +-------------------+
             | CTI Dataset       |
             | SQLite + reference|
             | taxonomy files    |
             +-------------------+
```

The diagram represents the primary analytical request path. Individual operations can also consume reference datasets or precomputed analytical artifacts.

The broader intelligence reporting and evidence-processing components remain separate application modules and are not all directly exposed as individual REST endpoints.

The Streamlit dashboard sends requests from its Python process through `dashboard/api_client.py`. Browser-side JavaScript does not call FastAPI directly in the current design. The dashboard entry point is `dashboard/app.py`; see the [Dashboard Installation and User Guide](../dashboard/README.md).

## 3. Component Responsibilities

### 3.1 Application Factory

**Module:** `api/main.py`

The `create_app()` function creates and configures the FastAPI application.

Responsibilities:

- Load or receive application settings.
- Configure the dedicated API logger.
- Configure OpenAPI and interactive documentation availability.
- Register the health, analytics, actors, and techniques routers.
- Store application settings in `application.state.api_settings`.

An optional `APISettings` argument enables deterministic application configuration during testing.

The module also defines `app = create_app()` for ASGI server execution.

### 3.2 Application Configuration

**Module:** `api/config.py`

The API uses an immutable `APISettings` dataclass.

Supported environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `ITI_API_LOG_LEVEL` | `INFO` | Set application logging severity |
| `ITI_API_DOCS_ENABLED` | `true` | Enable or disable API documentation |

Configuration values are validated before application creation.

Uvicorn host and port configuration are handled separately from `APISettings`.

### 3.3 API Routers

**Directory:** `api/routers/`

| Module | Responsibility |
|---|---|
| `health.py` | HTTP application health |
| `analytics.py` | Overview, rankings, categories and shared-technique reports |
| `actors.py` | Threat actor profiles and similarity |
| `techniques.py` | Technique co-occurrence and actor associations |

Routers handle HTTP-specific responsibilities, including:

- Request parameter validation.
- Dependency injection.
- Delegation to AnalyticsService.
- HTTP exception mapping.
- Response model validation.

Routers should not directly manage database connections or duplicate analytical SQL.

### 3.4 Analytics Service

**Module:** `analytics/service.py`

AnalyticsService is the application service layer used by the analytical REST endpoints.

It coordinates the retrieval and computation of analytical results through the existing analytics modules.

The service provides a separation between the HTTP transport layer and the underlying data-analysis implementation.

It can be replaced through FastAPI dependency overrides in API tests.

### 3.5 Response Schemas

**Module:** `api/schemas/analytics.py`

Pydantic response models define the structured HTTP responses returned by analytical endpoints.

They help validate output structure and provide schema information for OpenAPI.

### 3.6 Identifier Validation

**Module:** `api/validators.py`

ATT&CK identifier patterns and length limits are centralized.

Accepted actor identifiers:

- `G0016`
- `G0007`

Accepted technique identifiers:

- `T1078`
- `T1110.003`

Malformed identifiers are rejected by FastAPI with HTTP 422 before the route handler invokes AnalyticsService.

Syntactic validity does not establish that an actor or technique exists in the dataset.

### 3.7 Error Handling

**Module:** `api/errors.py`

Public error messages and HTTP 503 exception helpers are centralized.

Expected errors include:

- HTTP 404 for entities not found, where specified.
- HTTP 422 for invalid request parameters.
- HTTP 503 for unavailable analytical data sources.

Unexpected exceptions are handled by the framework's standard HTTP 500 behavior.

The implementation has been tested to avoid exposing internal exception details in selected HTTP 500 responses.

### 3.8 Logging

**Module:** `api/logging_config.py`

The API uses a dedicated Python logger:

`identity_threat_intelligence.api`

Properties:

- Configurable severity level.
- Standard error output.
- Timestamped messages.
- Propagation to the root logger disabled.
- Repeated configuration does not create duplicate managed handlers.

The logger configuration is process-wide, not isolated per FastAPI application instance.

Creating multiple application instances with different settings in the same process can change the shared logger level.

## 4. Data Access Architecture

### 4.1 Read-Only SQLite Access

**Module:** `database/readonly.py`

The `open_readonly_connection()` context manager centralizes read-only access to the SQLite database.

It provides:

- SQLite URI mode `mode=ro`.
- `PRAGMA query_only = ON`.
- `sqlite3.Row` row access.
- Automatic connection closure.
- Explicit failure when the database does not exist.

Analytics and the migrated intelligence evidence modules use this helper for database queries.

### 4.2 Separation of Read and Write Responsibilities

The API is designed for analytical reads.

Database writes belong to separate components responsible for:

- Data ingestion.
- Enrichment persistence.
- Database schema migrations.

Those components retain their own database access mechanisms.

The REST API does not expose database initialization, migration, ingestion, or mutation endpoints.

### 4.3 Reference Data

Some analytical features also depend on curated reference datasets, including the identity attack taxonomy and technique-category mappings.

A successful application startup does not guarantee that all data sources are available.

The `/health` endpoint confirms HTTP application availability, not complete data-source health.

## 5. Request Lifecycle

A typical analytical request follows these steps:

1. The client sends an HTTP GET request.
2. FastAPI resolves the matching route.
3. FastAPI validates path and query parameters.
4. Dependency injection provides an AnalyticsService instance.
5. The router delegates processing to the service.
6. The service accesses analytical modules and required data sources.
7. The router validates or transforms the result using Pydantic models.
8. FastAPI returns a JSON response.

Invalid requests can be rejected before invoking the service.

Expected operational failures are mapped to controlled HTTP responses.

## 6. Example Request Flow

### Threat Actor Similarity

```text
GET /api/v1/actors/similarity
    ?actor_a=G0016
    &actor_b=G0007
           |
           v
FastAPI query validation
           |
           v
Actors router
           |
           v
AnalyticsService.get_actor_similarity()
           |
           v
Actor-technique similarity analysis
           |
           v
Read-only analytical data access
           |
           v
ActorSimilarityResponse
           |
           v
HTTP 200 JSON
```

The request requires two syntactically valid ATT&CK group identifiers.

A well-formed but unknown actor can produce HTTP 404.

Malformed actor identifiers produce HTTP 422.

Unavailable database data can produce HTTP 503.

## 7. API Surface

The application currently exposes:

| Group | Endpoints |
|---|---:|
| Health | 1 |
| Analytics | 7 |
| Threat Actors | 4 |
| ATT&CK Techniques | 3 |
| **Total** | **15** |

All documented business endpoints use GET.

The API documentation routes are managed separately by FastAPI.

For the complete endpoint reference, see [REST API Reference](README.md).

## 8. Testing Architecture

API tests use FastAPI TestClient and pytest.

The application factory supports isolated test configuration.

Dependency overrides allow simulated AnalyticsService implementations to test HTTP behavior without requiring a live analytical query.

Existing test coverage includes:

- Endpoint response contracts.
- OpenAPI schema validation.
- ATT&CK identifier validation.
- Query parameter limits.
- Error response consistency.
- Information disclosure checks.
- Configuration and logging behavior.
- SQLite read-only guarantees.
- Analytics and evidence integrity.

Test coverage does not establish complete security assurance.

## 9. Architectural Decisions

### ADR-API-001 — FastAPI Application Factory

**Decision:** Use `create_app()` instead of relying exclusively on a fixed global application instance.

**Rationale:** Support configuration injection, test isolation, and predictable router registration.

### ADR-API-002 — Separate HTTP and Analytics Responsibilities

**Decision:** Delegate analytical operations to AnalyticsService.

**Rationale:** Avoid duplicating business logic in routers and improve maintainability and testability.

### ADR-API-003 — Centralized Read-Only SQLite Access

**Decision:** Use `open_readonly_connection()` for analytical and intelligence evidence reads.

**Rationale:** Consistent connection management and protection against database writes.

### ADR-API-004 — Centralized Validation and Errors

**Decision:** Use shared identifier patterns, numerical limits, and public error messages.

**Rationale:** Consistent behavior and reduced duplication.

### ADR-API-005 — Local Deployment Scope

**Decision:** Scope the current API implementation to local, controlled environments.

**Rationale:** Authentication, rate limiting, and production deployment security are not yet implemented.

### ADR-API-006 — Defer CORS Configuration

**Decision:** Do not configure CORS middleware in the current API.

**Rationale:** The implemented Streamlit dashboard uses server-side Python requests through `APIClient`, so its Python-to-FastAPI traffic does not require browser cross-origin permissions.

**Review trigger:** Direct cross-origin requests from browser-side application code.

## 10. Known Limitations

- No authentication or authorization layer.
- No rate limiting.
- No production deployment configuration.
- No dedicated request correlation or structured JSON logging.
- No distributed tracing or external monitoring integration.
- No dedicated database readiness endpoint.
- Dashboard integration has been validated locally, but production deployment requirements remain unassessed.
- Global logger settings are shared across application instances within the same process.

The API should not be exposed publicly without a deployment-specific security review.

## 11. Future Evolution

The local V1 includes the Streamlit analytics dashboard. Future work can extend its capabilities and deployment readiness.

Future architectural improvements may include:

- Additional operational observability.
- More advanced deployment configuration.
- Authentication and authorization where required.
- Security controls for network-accessible deployments.
- Enhanced intelligence enrichment capabilities in a future project version.

These are planned capabilities, not features currently implemented in V1.

## 12. Related Documentation

- [REST API Reference](README.md)
- [System Architecture](../architecture/system-architecture.md)
- [Analytics Engine](../architecture/analytics-engine.md)
- [Data Model](../architecture/data-model.md)
- [Intelligence Layer](../intelligence/intelligence-layer.md)
- [Evidence Traceability](../intelligence/evidence-traceability.md)
