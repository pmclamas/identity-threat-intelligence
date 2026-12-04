
# REST API Reference

## Overview

The Identity Threat Intelligence REST API provides read-only access to identity-focused MITRE ATT&CK analytics, threat actor profiles, technique relationships, and intelligence reports.

The API is implemented with FastAPI and exposes **15 GET endpoints**: one health endpoint and 14 versioned analytical endpoints.

**Base URL:** `http://127.0.0.1:8000`

**API version prefix:** `/api/v1`

**Data access:** SQLite read-only

**Interactive documentation:** `/docs`, when enabled

## Endpoint Reference

### Health

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Check API health |

The health endpoint confirms that the HTTP application is operational. It does not independently verify database availability.

### Analytics

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/v1/analytics/overview` | Retrieve identity threat intelligence overview |
| GET | `/api/v1/analytics/top-techniques` | Rank identity-related ATT&CK techniques |
| GET | `/api/v1/analytics/top-actors` | Rank identity-related threat actors |
| GET | `/api/v1/analytics/identity-categories` | Retrieve identity attack taxonomy and coverage report |
| GET | `/api/v1/analytics/identity-categories/{category_id}/techniques` | Retrieve mapped techniques and rationales for one identity category |
| GET | `/api/v1/analytics/category-distribution` | Retrieve identity attack category distribution |
| GET | `/api/v1/analytics/shared-techniques` | Retrieve consolidated shared-technique analytics |

The `top-techniques` and `top-actors` endpoints accept:

| Parameter | Type | Default | Validation |
|---|---|---|---|
| `limit` | Integer | 10 | 1–100 |

Example:

```bash
curl "http://127.0.0.1:8000/api/v1/analytics/top-techniques?limit=10"
```

#### Identity Category Technique Mappings

`GET /api/v1/analytics/identity-categories/{category_id}/techniques`

The path parameter is an identity taxonomy category ID, for example `ACCOUNT_ABUSE`. A successful response identifies the category, its technique count, and a list of mapped MITRE ATT&CK techniques. The list includes the category-to-technique mapping information used by the dashboard.

Example:

```bash
curl "http://127.0.0.1:8000/api/v1/analytics/identity-categories/ACCOUNT_ABUSE/techniques"
```

A known category without mappings, such as `IDENTITY_DISCOVERY` in the current dataset, returns HTTP 200 with an empty `techniques` list. An unknown well-formed category ID returns HTTP 404; an invalid identifier returns HTTP 422; unavailable required data returns HTTP 503.

### Threat Actors

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/v1/actors/similar-pairs` | Rank similar threat actor pairs |
| GET | `/api/v1/actors/similarity` | Compare two threat actors |
| GET | `/api/v1/actors/shared-techniques` | Retrieve techniques shared by two actors |
| GET | `/api/v1/actors/{actor_id}` | Retrieve a threat actor profile |

#### Similar Actor Pairs

`GET /api/v1/actors/similar-pairs`

| Parameter | Type | Default | Validation |
|---|---|---|---|
| `limit` | Integer | 10 | 1–100 |
| `min_shared` | Integer | 2 | 1–100 |

Example:

```bash
curl "http://127.0.0.1:8000/api/v1/actors/similar-pairs?limit=10&min_shared=2"
```

#### Actor Similarity

`GET /api/v1/actors/similarity`

Required parameters:

- `actor_a`: First ATT&CK group identifier.
- `actor_b`: Second ATT&CK group identifier.

Example:

```bash
curl "http://127.0.0.1:8000/api/v1/actors/similarity?actor_a=G0016&actor_b=G0007"
```

#### Shared Techniques

`GET /api/v1/actors/shared-techniques`

Required parameters:

- `actor_a`: First ATT&CK group identifier.
- `actor_b`: Second ATT&CK group identifier.

Example:

```bash
curl "http://127.0.0.1:8000/api/v1/actors/shared-techniques?actor_a=G0016&actor_b=G0007"
```

A well-formed but unknown actor identifier may produce an empty list for this endpoint.

#### Threat Actor Profile

`GET /api/v1/actors/{actor_id}`

Example:

```bash
curl "http://127.0.0.1:8000/api/v1/actors/G0016"
```

A well-formed but unknown actor identifier returns HTTP 404.

### ATT&CK Techniques

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/v1/techniques/cooccurrence` | Calculate co-occurrence between two techniques |
| GET | `/api/v1/techniques/top-cooccurrences` | Rank co-occurring technique pairs |
| GET | `/api/v1/techniques/{technique_id}/actors` | Retrieve actors associated with a technique |

#### Technique Co-occurrence

`GET /api/v1/techniques/cooccurrence`

Required parameters:

- `technique_a`: First ATT&CK technique identifier.
- `technique_b`: Second ATT&CK technique identifier.

The two identifiers must be different.

Example:

```bash
curl "http://127.0.0.1:8000/api/v1/techniques/cooccurrence?technique_a=T1078&technique_b=T1110.003"
```

An unknown or unassociated technique returns HTTP 404. Comparing a technique with itself returns HTTP 422.

#### Top Co-occurrences

`GET /api/v1/techniques/top-cooccurrences`

| Parameter | Type | Default | Validation |
|---|---|---|---|
| `limit` | Integer | 10 | 1–100 |
| `min_shared` | Integer | 2 | 1–100 |
| `hierarchy_mode` | String | `different_families` | See allowed values |

Allowed `hierarchy_mode` values:

- `all`
- `exclude_parent_child`
- `different_families`

Example:

```bash
curl "http://127.0.0.1:8000/api/v1/techniques/top-cooccurrences?limit=10&min_shared=2&hierarchy_mode=different_families"
```

#### Actors by Technique

`GET /api/v1/techniques/{technique_id}/actors`

Example:

```bash
curl "http://127.0.0.1:8000/api/v1/techniques/T1078/actors"
```

A well-formed but unknown technique identifier returns an empty list.

## Identifier Validation

The API validates MITRE ATT&CK identifiers before executing analytics operations.

| Identifier | Accepted format | Examples |
|---|---|---|
| Threat actor | `G` followed by four digits | `G0016`, `G0007` |
| Technique | `T` followed by four digits | `T1078` |
| Sub-technique | Technique identifier followed by a dot and three digits | `T1110.003` |

Malformed identifiers return HTTP 422.

A correctly formatted identifier is not necessarily present in the database. Unknown entities retain the endpoint-specific behavior described above.

## HTTP Responses

The API uses the following status codes:

| Status | Meaning |
|---|---|
| 200 | Successful request |
| 404 | Entity not found, where defined by the endpoint |
| 405 | HTTP method not allowed |
| 422 | Invalid path or query parameters |
| 500 | Unexpected server error |
| 503 | Analytics database or required data source unavailable |

Typical documented database availability error:

```json
{
  "detail": "Analytics database unavailable"
}
```

The identity category endpoints use:

```json
{
  "detail": "Analytics data source unavailable"
}
```

The API avoids exposing internal database paths through these controlled HTTP 503 responses.

HTTP 422 validation responses use the FastAPI/Pydantic validation error format. Their detailed structure depends on the rejected parameter and validation rule.

For complete response schemas, consult the generated OpenAPI specification.

## Configuration

The API supports:

| Environment variable | Default | Purpose |
|---|---|---|
| `ITI_API_LOG_LEVEL` | `INFO` | Configure API logging severity |
| `ITI_API_DOCS_ENABLED` | `true` | Enable or disable OpenAPI and interactive documentation |

Supported logging levels:

- `DEBUG`
- `INFO`
- `WARNING`
- `ERROR`
- `CRITICAL`

When `ITI_API_DOCS_ENABLED=false`, the documentation endpoints are unavailable, but the analytical endpoints remain operational.

## Running the API

From the project root, with the virtual environment activated:

```bash
python3 -m uvicorn identity_threat_intelligence.api.main:app \
  --host 127.0.0.1 \
  --port 8000
```

This configuration binds Uvicorn to the local loopback interface.

The API requires the existing project SQLite database and reference datasets for analytics requests. The application does not initialize the database automatically.

To start the API and the Streamlit dashboard together, see the [Dashboard Installation and User Guide](../dashboard/README.md).

## Testing

Execute the complete test suite:

```bash
python3 -m pytest -q -W error
```

Historical baseline (November 24, 2026): **532 tests passing**.

V1 integration baseline (December 2, 2026): **799 tests passing**, with **14/14 full-stack API smoke checks** and **24/24 Streamlit browser checks**. The smoke-check count is not the number of endpoints.

## Security Scope

The V1 API is intended for local, controlled development.

Implemented controls include:

- Strict ATT&CK identifier validation.
- Query parameter limits.
- Centralized public error messages.
- SQLite read-only access.
- Configurable interactive documentation.
- Dedicated application logging.
- Automated security regression tests.

Authentication and rate limiting are not currently implemented.

CORS middleware is not configured. The implemented Streamlit dashboard uses a server-side Python `APIClient` (HTTPX) to call FastAPI; this local integration was validated on December 2, 2026. The current dashboard does not require browser-side cross-origin requests to FastAPI. CORS is not an authentication or authorization control.

The API must not be exposed publicly without reviewing authentication, network access, HTTPS, rate limiting, operational logging, and deployment security.
