# GCP Service Last Access API (FastAPI)

A FastAPI service that discovers **Google Cloud Run** and **Google App Engine** services in a GCP project, queries **Google Cloud Logging** for each service's most recent access/request log, and returns a unified list of services with their last access dates (as JSON or CSV).

The service itself is ready to deploy on **both Cloud Run** (`Dockerfile`) and **App Engine Standard** (`app.yaml`).

## Documentation

| Document | Markdown | Print-Ready PDF | Word (.docx) |
| --- | --- | --- | --- |
| **Technical Documentation** (with Architecture Diagram) | [docs/Technical_Documentation.md](docs/Technical_Documentation.md) | [docs/Technical_Documentation.pdf](docs/Technical_Documentation.pdf) | [docs/Technical_Documentation.docx](docs/Technical_Documentation.docx) |
| **Functional Documentation** (Business Perspective) | [docs/Functional_Documentation.md](docs/Functional_Documentation.md) | [docs/Functional_Documentation.pdf](docs/Functional_Documentation.pdf) | [docs/Functional_Documentation.docx](docs/Functional_Documentation.docx) |
| **System Architecture Diagram** | [docs/architecture_diagram.png](docs/architecture_diagram.png) | — | — |

## Features

- **Dual-platform discovery**: Lists Cloud Run services (via `google-cloud-run` v2 across specified or auto-discovered regions) and App Engine services (via `google-cloud-appengine-admin` v1).
- **Accurate request log inspection**:
  - Cloud Run: `run.googleapis.com/requests` (`resource.type="cloud_run_revision"`)
  - App Engine Standard & Flexible: `appengine.googleapis.com/request_log` and `appengine.googleapis.com/nginx.request` (`resource.type="gae_app"`)
  - Optional `log_scope=all` to check any log entry rather than HTTP request logs only.
- **Quota-aware fetching**: Queries at most 1 entry per service (`order_by="timestamp desc"`, `max_results=1`) with bounded concurrency and exponential backoff on HTTP 429/503/504 errors.
- **Graceful partial failures**: If only Cloud Run or only App Engine is enabled in a project, the other platform is still reported alongside a non-fatal warning.
- **JSON & CSV output**: Download an audit-ready CSV via `?format=csv`.

## Required GCP APIs & IAM Roles

Enable these APIs in your target project:
- `run.googleapis.com` (Cloud Run Admin API)
- `appengine.googleapis.com` (App Engine Admin API)
- `logging.googleapis.com` (Cloud Logging API)
- `containeranalysis.googleapis.com` (Artifact / Container Analysis API — for container CVE vulnerability scanning)

Grant the caller / runtime service account these read-only roles:
- `roles/run.viewer` — list Cloud Run services and revisions
- `roles/appengine.appViewer` — list App Engine services, versions, and application metadata
- `roles/logging.viewer` — read Cloud Logging entries
- `roles/containeranalysis.occurrences.viewer` — read Artifact / Container Analysis vulnerability occurrences (optional; App Engine End-of-Support runtime checks run even without it)

## Local Setup

1. Create a virtual environment and install dependencies:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```
2. Configure `config.json` (gitignored — copied from `config.example.json`):
   ```bash
   cp config.example.json config.json
   ```
   Edit `config.json` and set your `google_application_credentials` path and `project_id`:
   ```json
   {
     "google_application_credentials": "/path/to/your-service-account-key.json",
     "project_id": "your-gcp-project-id",
     "cloud_run_regions": [],
     "default_lookback_days": 30,
     "log_fetch_max_concurrency": 5,
     "log_level": "INFO"
   }
   ```
   *(If `google_application_credentials` is left empty, the service falls back to Application Default Credentials, such as `gcloud auth application-default login` locally or the attached service account on Cloud Run / App Engine.)*
3. Start the server:
   ```bash
   uvicorn app:app --reload --port 8080
   ```

Interactive OpenAPI docs are available at `http://localhost:8080/docs`.

## API Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/health` | Health check |
| `GET` | `/api/v1/services/discover` | Fast Cloud Run + App Engine service discovery (used by the web dashboard) |
| `POST` | `/api/v1/services/check-logs` | Stateless time-bounded log check for a batch of services (App Engine Standard safe) |
| `GET` | `/api/v1/services/last-access` | Combined Cloud Run + App Engine last-access report |
| `GET` | `/api/v1/services/last-access/stream` | Incremental SSE stream of services and last-access logs |
| `GET` | `/api/v1/services/cloud-run/last-access` | Cloud Run services only |
| `GET` | `/api/v1/services/app-engine/last-access` | App Engine services only |

### Common Query Parameters

- `project_id`: Target GCP project ID (defaults to `project_id` in `config.json`, `GOOGLE_CLOUD_PROJECT`, or credentials/ADC).
- `platforms`: Repeat to filter (`?platforms=cloud_run&platforms=app_engine`).
- `regions`: Optional Cloud Run regions (`?regions=us-central1,europe-west1`). Defaults to `cloud_run_regions` in `config.json`, `CLOUD_RUN_REGIONS` env var, or auto-discovery across all Cloud Run regions.
- `lookback_days`: Days to look back in Cloud Logging (`1`–`3650`, default `30`). Note: GCP's `_Default` log bucket retains logs for 30 days unless configured longer.
- `log_scope`: `requests` (default, HTTP access logs) or `all` (any log entry).
- `sort_by`: `last_access_desc` (default), `last_access_asc` (stale/unused first), or `name`.
- `include_latest_log`: `true` (default) or `false`.
- `format`: `json` (default) or `csv`.

### Example Requests

```bash
# JSON report for both Cloud Run and App Engine (last 30 days)
curl "http://localhost:8080/api/v1/services/last-access?project_id=my-gcp-project"

# Find least-recently-used / idle services and download as CSV
curl -o services_last_access.csv \
  "http://localhost:8080/api/v1/services/last-access?project_id=my-gcp-project&sort_by=last_access_asc&format=csv"
```

### Example JSON Response

```json
{
  "project_id": "my-gcp-project",
  "generated_at": "2026-12-08T17:00:00Z",
  "lookback_days": 30,
  "window_start": "2026-11-08T17:00:00Z",
  "log_scope": "requests",
  "platforms_queried": ["cloud_run", "app_engine"],
  "summary": {
    "total_services": 2,
    "cloud_run_services": 1,
    "app_engine_services": 1,
    "services_with_recent_access": 2,
    "services_without_recent_access": 0
  },
  "services": [
    {
      "platform": "cloud_run",
      "service_name": "billing-api",
      "location": "us-central1",
      "url": "https://billing-api-xyz-uc.a.run.app",
      "last_access_date": "2026-12-08",
      "last_access_timestamp": "2026-12-08T16:45:12Z",
      "days_since_last_access": 0,
      "last_deployed_at": "2026-11-20T10:00:00Z",
      "latest_log": {
        "timestamp": "2026-12-08T16:45:12Z",
        "log_name": "projects/my-gcp-project/logs/run.googleapis.com%2Frequests",
        "severity": "INFO",
        "http_method": "GET",
        "http_status": 200,
        "request_url": "https://billing-api-xyz-uc.a.run.app/v1/invoices",
        "revision_or_version": "billing-api-00012-abc"
      },
      "log_fetch_error": null
    },
    {
      "platform": "app_engine",
      "service_name": "default",
      "location": "us-central",
      "url": "https://my-gcp-project.uc.r.appspot.com",
      "last_access_date": "2026-12-04",
      "last_access_timestamp": "2026-12-04T09:15:00Z",
      "days_since_last_access": 4,
      "last_deployed_at": null,
      "latest_log": {
        "timestamp": "2026-12-04T09:15:00Z",
        "log_name": "projects/my-gcp-project/logs/appengine.googleapis.com%2Frequest_log",
        "severity": "INFO",
        "http_method": "POST",
        "http_status": 201,
        "request_url": "https://my-gcp-project.uc.r.appspot.com/tasks",
        "revision_or_version": "20261115t120000"
      },
      "log_fetch_error": null
    }
  ],
  "warnings": []
}
```

## Deployment

### Deploy to Cloud Run

```bash
gcloud run deploy gcp-service-last-access \
  --source . \
  --region us-central1 \
  --service-account log-reader-sa@your-gcp-project-id.iam.gserviceaccount.com \
  --set-env-vars GOOGLE_CLOUD_PROJECT=your-gcp-project-id,DEFAULT_LOOKBACK_DAYS=30 \
  --no-allow-unauthenticated
```

### Deploy to App Engine Standard

```bash
gcloud app deploy app.yaml --project your-gcp-project-id
```

### Continuous Deployment via Cloud Build

This repository includes `cloudbuild.yaml` to run unit tests and deploy `app.yaml` to App Engine (`gcloud app deploy app.yaml --quiet --promote`). Connect the repository in Cloud Build (Repositories / Triggers) and point a push trigger on `main` to `cloudbuild.yaml`.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
