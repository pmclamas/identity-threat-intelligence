# Dashboard Installation and User Guide

Use the Streamlit dashboard to explore identity-related MITRE ATT&CK techniques, compare threat actors and inspect category mappings. Your browser connects to Streamlit. The dashboard's Python client queries the FastAPI service, which reads the project data.

## Prerequisites

Run all commands from the repository root in a checkout containing `src/identity_threat_intelligence/dashboard/app.py`. Use Python 3.11 or later. The two HTTP checks below use `curl`.

The analytical pages require the populated project database at `data/processed/identity_threat_intelligence.db`. The category views also use `data/reference/identity_attack_categories.csv` and `data/reference/identity_technique_categories.csv`. For a fresh dataset, prepare the SQLite schema, apply the project migrations and complete ingestion before using the dashboard. [Data provenance](../datasets/data-provenance.md) · [Transactional ingestion](../architecture/transactional-ingestion.md) · [Run the ingestion pipeline](../../README.md#pipeline-execution)

## Install

For a new checkout, create the virtual environment once.

```bash
python3 -m venv .venv
```

Activate the project environment and install the runtime dependencies, including Streamlit and `httpx`.

```bash
source .venv/bin/activate
python3 -m pip install -e .
```

For development, use `python3 -m pip install -e '.[dev]'` to include the test tools. The dependency versions are defined in the [project manifest](../../pyproject.toml).

## Start the two services

### Terminal 1 — FastAPI

```bash
source .venv/bin/activate
python3 -m uvicorn identity_threat_intelligence.api.main:app \
  --host 127.0.0.1 --port 8000
```

Keep this terminal open for API logs.

### Terminal 2 — Streamlit

From the same repository root, activate the environment and check the API.

```bash
source .venv/bin/activate
curl -fsS http://127.0.0.1:8000/health | python3 -m json.tool
curl -fsS -o /dev/null -w 'Overview HTTP %{http_code}\n' \
  http://127.0.0.1:8000/api/v1/analytics/overview
```

The health response should contain `"status": "ok"`. The second command should print `Overview HTTP 200`, confirming that the service can also answer the overview query. Start Streamlit in this terminal.

```bash
python3 -m streamlit run src/identity_threat_intelligence/dashboard/app.py \
  --server.address 127.0.0.1 --server.port 8501
```

Open the dashboard, look for `API: Connected` in the sidebar and select **Intelligence Overview**. The metric cards and rankings should load. To stop the services, press `Ctrl+C` in each terminal. [Open the local dashboard](http://127.0.0.1:8501)

## Configure the API address

Streamlit reads `ITI_DASHBOARD_API_URL` from its environment. The default is `http://127.0.0.1:8000`. Use the HTTP or HTTPS origin, with a hostname and an optional port from 1 to 65535. Surrounding whitespace and trailing slashes are removed. A URL containing credentials, an application path such as `/api/v1`, a query string or a fragment triggers a configuration error.

For example, to run the API on port 8100, change Uvicorn's `--port` to `8100`. Run the following in the Streamlit terminal before launching the dashboard.

```bash
export ITI_DASHBOARD_API_URL=http://127.0.0.1:8100
```

Use that port for the API checks as well. Open Streamlit on port 8501 in the browser. To restore the default API address, run `unset ITI_DASHBOARD_API_URL` in the Streamlit terminal and restart the dashboard.

## Explore the four pages

| Page | Try it | How to read the result |
|---|---|---|
| **Intelligence Overview** | Inspect the technique and actor rankings. Switch the category chart between **Techniques** and **Threat Actors**. | The technique ranking counts distinct groups associated with each technique. The actor ranking counts distinct selected techniques associated with each group. Both reflect ATT&CK documentation coverage. |
| **Threat Actor Analysis** | Enter `G0016` (APT29) and select **Search Threat Actor** to open its profile. Then compare `G0016` with `G0007` using **Compare Actors** and inspect the shared techniques. | Jaccard similarity is the number of shared techniques divided by the number of distinct techniques across both groups. The underlying techniques show what drives the score. |
| **Technique Correlation** | Enter `T1078` (Valid Accounts) and `T1110` (Brute Force), then select **Analyze Co-occurrence** to see the shared actors. | A shared actor has documented associations with both techniques. Establishing that they occurred together in a specific incident requires incident-level evidence. |
| **Identity Attack Categories** | Select **Account Abuse** (`ACCOUNT_ABUSE`), request its technique details and inspect the classification rationale for `T1078`. Request details again after changing category. | A technique can map to multiple categories. The total number of mappings can therefore exceed the number of distinct techniques. A defined category can also have zero mappings. |

## Troubleshooting

| Symptom | What to check |
|---|---|
| `Dashboard API configuration is invalid.` | Check `ITI_DASHBOARD_API_URL` in the terminal launching Streamlit. For the default setup use `http://127.0.0.1:8000`. Restart Streamlit after correcting the value. |
| The sidebar cannot reach the API. | Run the health check against the configured host and port. Check that Uvicorn is running on that address, then retry the dashboard action. |
| Health succeeds, but an analytical request fails. | Run the overview check and inspect the Uvicorn log. Verify the database path and schema. For a category-specific failure, also check the two reference CSV files under `data/reference/`. |
| Python reports `No module named streamlit`. | Activate the project's `.venv` in the Streamlit terminal and run `python3 -m pip install -e .` from the repository root. |

For endpoint parameters and response codes, see the [REST API reference](../api/README.md).
