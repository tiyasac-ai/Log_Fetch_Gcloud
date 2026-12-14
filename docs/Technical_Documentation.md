# Technical Documentation — GCP Services Last Access Monitor

| Attribute | Value |
| --- | --- |
| **Service / App Name** | `log-access-monitor` (*GCP Service Last Access API*, v1.0.0) |
| **Production URL** | `https://log-access-monitor-dot-pitchhubsmes.ew.r.appspot.com/` |
| **Source Repository** | `https://github.com/tiyasac-ai/Log_Fetch_Gcloud` (Public, branch `main`, commit `6e9ab19`) |
| **GCP Hosting** | App Engine Standard (`python312`, `europe-west1`, `F2`, `min_instances: 0`, `max_instances: 4`) |
| **Runtime Service Account** | `893379612030-compute@developer.gserviceaccount.com` (also portable to Cloud Run via `Dockerfile`) |
| **Edge Security** | HTTPS enforced (`secure: always`) behind Google Cloud Identity-Aware Proxy (IAP) |

---

## 1. System Overview & Architecture

**GCP Services — Last Access Monitor** is a stateless Python/FastAPI web service and single-page dashboard that discovers **Cloud Run** and **App Engine** services in a Google Cloud project and queries **Cloud Logging** to determine each service's most recent access timestamp, HTTP request metadata, and staleness (days since last access).

![System Architecture Diagram](./architecture_diagram.png)

### Architectural Highlights
- **Stateless Incremental Design for App Engine Standard**: App Engine Standard buffers full HTTP responses until handler completion, which breaks long-lived Server-Sent Events (SSE) progress updates on large projects. The dashboard therefore uses a fast two-phase HTTP pattern: `GET /api/v1/services/discover` (~1.8s for 428 services) followed by parallel per-platform `POST /api/v1/services/check-logs` batch calls (40 services, 10s server time budget per call). Every request finishes cleanly in seconds and scales horizontally across `0–4` App Engine instances with zero shared in-memory session state.
- **Zero-Framework Frontend**: `templates/index.html` is a self-contained vanilla HTML/CSS/JS SPA (no external CDN scripts), eliminating supply-chain risk and minimizing cold-start latency.

---

## 2. Repository Structure & Technology Stack

| File | Responsibility | Key Stack / Libraries |
| --- | --- | --- |
| `app.py` | FastAPI routes, Pydantic v2 validation, `asyncio.to_thread` offloading, SSE bridge, CSV/JSON responses | `fastapi >=0.115`, `uvicorn[standard] >=0.32` |
| `gcp_service.py` | `GCPLogAccessAnalyzer`: thread-safe ADC/client cache, service discovery, batched log sweeps, rate limiter, backoff | `google-cloud-run`, `google-cloud-appengine-admin`, `google-cloud-logging`, `google-auth` |
| `config.py` | Layered config loader (`APP_CONFIG_FILE` / `config.json` -> env vars -> defaults) | Stdlib `json`, `dataclasses`, `os` |
| `templates/index.html` | Interactive dashboard: KPI cards, filters, chunked batch loader (`AbortController`), detail drawer, client-side CSV export | Native Fetch API, ES6+, CSS Grid/Flexbox |
| `app.yaml` / `Dockerfile` | App Engine Standard descriptor (`F2`, `uvicorn`) & portable Cloud Run container (`python:3.12-slim`, non-root `appuser`) | App Engine Python 3.12 / Docker |
| `cloudbuild.yaml` | CI/CD pipeline: installs deps, runs unit tests, executes `gcloud app deploy app.yaml --quiet --promote` | Google Cloud Build (`europe-west1`) |
| `tests/test_service.py` | 21 automated unit & regression tests (filters, ADC lock safety, batched sweeps, stateless endpoints, config fallback) | Stdlib `unittest`, `unittest.mock` |

---

## 3. API Interface Reference

| Method & Path | Purpose | Key Query / Body Parameters | Typical Latency (`pitchhubsmes`) |
| --- | --- | --- | --- |
| `GET /` (`/dashboard`) | Serves the interactive web dashboard HTML | — | `<50 ms` |
| `GET /health`, `/favicon.ico` | Liveness probe (`200 OK`) and quiet favicon (`204`) | — | `<10 ms` |
| `GET /api/v1/config-summary` | Non-secret UI defaults (`project_id`, lookback, regions) | — | `<20 ms` |
| `GET /api/v1/services/discover` | Parallel Cloud Run + App Engine service discovery | `project_id`, `platforms`, `regions`, `lookback_days`, `log_scope` | `~1.8 s` (428 svcs) |
| `POST /api/v1/services/check-logs` | Stateless time-bounded log sweep for a batch (<=100 svcs) | JSON: `project_id`, `platform`, `services[]`, `lookback_days`, `log_scope`, `max_seconds` (1–45, default 10) | `~8–11 s` (40 svcs) |
| `GET /api/v1/services/last-access` | Full synchronous report (also `/cloud-run/...`, `/app-engine/...`) | `project_id`, `platforms`, `regions`, `lookback_days` (1–3650), `log_scope` (`requests`\|`all`), `sort_by`, `format` (`json`\|`csv`) | `~61 s` (full project) |
| `GET /api/v1/services/last-access/stream` | Incremental SSE stream (`text/event-stream`) for non-buffered runtimes (Cloud Run / local) | Same as `/last-access` (excl. `format`) | Streaming (15s keepalive) |

---

## 4. Core Engine Algorithms & Reliability Engineering

### 4.1 Multi-Platform Service Discovery
- **Cloud Run**: Attempts a single wildcard RPC `projects/{project_id}/locations/-` via `run_v2.ServicesClient`. If unsupported (`400`/`501`), dynamically queries `GET /v2/projects/{project_id}/locations` (falling back to a curated 38-region list) using a `ThreadPoolExecutor` (`>=8` workers).
- **App Engine**: Calls `ApplicationsClient.get_application` (for region & `default_hostname`) and `ServicesClient.list_services`, constructing canonical URLs (`https://{service}-dot-{default_hostname}`).
- **Partial-Failure Tolerance**: Failure on one platform (e.g., disabled API) appends a non-fatal warning while returning full results for the other platform.

### 4.2 Batched Exclusion-Sweep Log Resolution
Querying Cloud Logging individually per service quickly exhausts GCP's **60 read requests/minute/project** quota on projects with hundreds of services. Instead, `GCPLogAccessAnalyzer` uses a **batched exclusion sweep**:
1. Groups up to **40 services** per Cloud Logging filter (`order_by="timestamp desc"`, `page_size=1000`), targeting `run.googleapis.com%2Frequests` (Cloud Run) and `appengine.googleapis.com%2Frequest_log` OR `nginx.request` (App Engine) when `log_scope=requests`.
2. Executes **strictly one GAPIC RPC per page** (`gapic_api.list_log_entries(..., timeout=30.0)`) to prevent hidden SDK auto-pagination.
3. Resolves every active service seen on the page immediately and **excludes resolved services** from the next round's filter so high-traffic services never mask quieter ones; idle services are confirmed together once no pages remain (capped at 15 empty pages/round).
4. In `POST /api/v1/services/check-logs`, once `max_seconds` elapses after at least 1 RPC, the step returns `resolved[]`, `remaining[]`, and `done: false` so the client seamlessly continues in the next short HTTP call.

### 4.3 Concurrency, Rate Limiting & Thread Safety
- **Deadlock-Free Client Caching**: Uses a dedicated `_credentials_lock` (`threading.Lock`) inside `_get_credentials()` and a separate `_client_lock` (`threading.RLock`) for lazy SDK client initialization, loading credentials *outside* `_client_lock` so ADC initialization never self-deadlocks across concurrent requests.
- **Quota & Retry Controls**: A thread-safe token-bucket `_RateLimiter` (`min_interval_seconds=1.1`, `burst_capacity=12`) paces Cloud Logging reads below 60 req/min. `_call_with_backoff` retries transient errors (`429`, `503`, `504`, `ResourceExhausted`, `ServiceUnavailable`, `DeadlineExceeded`) up to 5 times with exponential backoff (2.0s base for 429, 0.75s otherwise, capped at 30s + jitter).

---

## 5. Security, IAM & Configuration

- **Authentication & Perimeter**: Incoming browser and API traffic is gated by **Google Cloud IAP** over HTTPS (`secure: always`). Outbound GCP calls use **Application Default Credentials (ADC)** from the attached runtime service account (`893379612030-compute@developer.gserviceaccount.com`), or a local `config.json` path during development (`config.json` is gitignored and never exposed by `/api/v1/config-summary`).
- **Required GCP APIs**: `run.googleapis.com`, `appengine.googleapis.com`, `logging.googleapis.com`.
- **Minimum Read-Only IAM Roles**: `roles/run.viewer`, `roles/appengine.appViewer`, `roles/logging.viewer` (strictly read-only; no workload mutations).
- **Input & XSS Controls**: Strict regex validation on `project_id` (`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`) and `regions`, Cloud Logging filter literal escaping (`\` and `"`), and HTML/URL protocol escaping in the frontend.
- **Configuration Precedence**: Query parameter -> `config.json` (if present) -> Environment variables (`GOOGLE_CLOUD_PROJECT`, `DEFAULT_LOOKBACK_DAYS=30`, `LOG_FETCH_MAX_CONCURRENCY=5`, `CLOUD_RUN_REGIONS`, `LOG_LEVEL`) -> ADC project fallback.

---

## 6. Deployment, CI/CD & Verified Benchmarks

- **Deployment**: Deployed via `gcloud app deploy app.yaml --project=pitchhubsmes --quiet --promote` (serving version `20261209t161044`) with `source-context.json` linking runtime stack traces/versions directly to `tiyasac-ai/Log_Fetch_Gcloud`.
- **CI/CD**: `cloudbuild.yaml` runs all 21 unit tests in `python:3.12-slim` before deploying to App Engine. Because corp org policy (`constraints/iam.workloadIdentityPoolProviders`) blocks external GitHub Actions OIDC, Cloud Build's 2nd-gen GitHub connection (`log-access-monitor-github`, `europe-west1`) is used for `main`-branch triggers.
- **Production Benchmark (`pitchhubsmes`, Dec 2026)**:
  - **Discovery**: `428` total services (`293` Cloud Run across 6 regions + `135` App Engine) in **`1.75–1.90 s`**.
  - **Incremental Batch Resolution**: `40` Cloud Run services in **`11.27 s`**; `40` App Engine services in **`8.22 s`**.
  - **Full Project Scan (30-day lookback)**: `275` active + `153` idle services resolved in **`~61 s`** using only **`37` Cloud Logging RPCs** (`0` warnings/errors).
- **Operational Constraints**: GCP's `_Default` log bucket retains logs for **30 days** unless custom retention is configured; lookback windows >30 days only return older entries if bucket retention was extended.
