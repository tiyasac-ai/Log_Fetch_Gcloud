# Functional Documentation — GCP Services Last Access Monitor

| Document Information | Details |
| --- | --- |
| **Application Name** | GCP Services — Last Access Monitor |
| **Application URL** | `https://log-access-monitor-dot-pitchhubsmes.ew.r.appspot.com/` |
| **Target Environment** | Google Cloud Platform — Cloud Run & App Engine Services (Default Project: `pitchhubsmes`) |
| **Primary Audience** | Cloud Operations, FinOps / Cost Governance, Engineering & Demo Leads, Security Reviewers |
| **Access Mode** | Read-Only Self-Service Web Dashboard & Audit CSV Export (Protected by Google Cloud IAP) |

---

## 1. Executive Summary

Organizations running shared Google Cloud projects—particularly customer demo hubs, prototyping sandboxes, and multi-team environments—accumulate hundreds of Cloud Run and App Engine services over time. Determining which services are actively serving customers versus which ones are abandoned requires manually checking multiple regional Cloud Run consoles, App Engine dashboards, and Cloud Logging queries.

**GCP Services — Last Access Monitor** provides a single, self-service operational dashboard that automatically inventories every Cloud Run and App Engine service in a Google Cloud project and reports its exact **last access date**, **days of inactivity**, and **latest HTTP request details**.

In the `pitchhubsmes` project alone, the application discovers **428 services** (293 Cloud Run services across 6 regions and 135 App Engine services) in under **2 seconds** and flags **153 services (~36%) with zero access in the last 30 days**—turning a multi-hour manual audit into a one-minute self-service workflow.

---

## 2. Business Problem & Objectives

### Challenges Addressed
- **Serverless Sprawl & Hidden Costs**: Customer demos, proof-of-concept prototypes, and legacy versions remain deployed long after engagements end, consuming idle/minimum instance budgets, storage, and quota limits (such as App Engine service limits).
- **Fragmented Visibility**: Cloud Run services are distributed across multiple geographic regions while App Engine services live in a separate console view; Google Cloud does not provide a single built-in "last accessed date" table across both platforms.
- **Security & Hygiene Exposure**: Forgotten, unmaintained endpoints enlarge the organization's external attack surface and risk outdated dependencies remaining live.
- **Slow Audit & Cleanup Cycles**: Engineering leads and Cloud Ops teams lack an audit-ready export to coordinate decommissioning sign-off with service owners.

### Business Objectives
1. **Instant Cross-Platform Visibility**: Consolidate Cloud Run and App Engine inventory into one searchable view within seconds.
2. **Data-Driven Decommissioning**: Clearly separate actively used services from confirmed idle candidates using verifiable log evidence.
3. **Zero Operational Risk**: Operate strictly in **read-only mode**—providing complete transparency without any capability to stop, alter, or delete production workloads.
4. **Audit-Ready Reporting**: Deliver one-click CSV exports suitable for governance reviews, FinOps spreadsheets, and owner outreach.

---

## 3. Target Users & Stakeholder Personas

| Stakeholder Role | Primary Business Need | How They Use the Application | Typical Cadence |
| --- | --- | --- | --- |
| **Cloud Ops / FinOps Lead** | Reduce wasted cloud spend and prevent hitting project service quotas | Filters by **No Recent Access**, sorts **Stale / Idle First**, and exports CSV for cleanup campaigns | Monthly / Quarterly |
| **Engineering / Demo Team Lead** | Verify whether team demos and prototypes are actively used before retiring or refreshing them | Searches by customer/demo name, opens the detail drawer to check last request date and HTTP status | Weekly / Pre-Demo |
| **Security & Compliance Reviewer** | Identify abandoned endpoints and verify whether services are receiving unexpected traffic or errors | Reviews `4xx`/`5xx` status badges, switches Log Scope to **All Logs**, and jumps directly to Cloud Logging Explorer | Monthly / Audit Cycles |
| **Project / Platform Administrator** | Audit multiple GCP projects from one interface without CLI setup | Enters alternate GCP Project IDs in the project selector and generates per-project CSV snapshots | Ad-hoc / Governance |

---

## 4. Core Functional Capabilities

### 4.1 Executive KPI Summary Cards
Five interactive summary cards at the top of the dashboard update dynamically as services are scanned and act as **one-click quick filters**:
- **Total Services**: Complete count of discovered Cloud Run and App Engine services (click to reset filters).
- **Cloud Run**: Total Cloud Run services across all regions (click to filter to Cloud Run).
- **App Engine**: Total App Engine services in the project (click to filter to App Engine).
- **Accessed Recently**: Services with verified traffic inside the selected lookback window.
- **No Recent Access**: Services confirmed to have zero matching activity in the lookback window.

### 4.2 Interactive Search, Filtering & Sorting Controls
- **Search Services**: Instant free-text filtering across service name, region/location, service URL, and platform—responsive even while log checks are still running.
- **GCP Project ID**: Defaults automatically to the host project (`pitchhubsmes`) and allows authorized users to query another accessible GCP project on demand.
- **Platform Filter**: View **All Platforms**, **Cloud Run**, or **App Engine**.
- **Access Status Filter**: Filter by **All Statuses**, **Accessed Recently**, **No Recent Access**, or **Still Checking**.
- **Lookback Window**: Configurable evaluation period of **7, 30 (default), 60, 90, or 365 days**.
- **Log Scope**:
  - **HTTP Requests (default)**: Measures genuine inbound web/API access (recommended for usage and decommissioning decisions).
  - **All Logs**: Includes background startup, system, and application logs (useful for detecting non-HTTP background activity).
- **Sort Order**: **Most Recent First** (default), **Stale / Idle First** (surfaces decommissioning candidates at the top), or **Name (A–Z)**.

### 4.3 Live Progressive Loading & Execution Controls
- **Immediate Inventory Display**: All services appear in the table within ~2 seconds so users can start searching and filtering immediately while access dates fill in batch by batch.
- **Live Progress Banner**: Displays current scan phase, `checked / total` progress bar, and elapsed timer.
- **Stop & Refresh Controls**: Users can click **Stop** at any time to halt an in-progress scan while keeping already-loaded rows visible, or click **Pull Latest Logs** to run a fresh scan.

### 4.4 Service Detail Drawer & Quick Action Links
- **Inline Quick Links**: Every table row provides direct one-click links to **Open** the live service URL, view the service in **GCP Console** (metrics/revisions), or launch **Cloud Logging** pre-filtered to that exact service.
- **Slide-Over Detail Drawer**: Clicking any service row opens a detailed panel showing UTC date, local timestamp, UTC ISO timestamp, exact days since last access, last deployed date, service URL, and latest request details (HTTP method, status code, request path, severity, revision/version, and log stream).

### 4.5 One-Click Audit CSV Export
Clicking **Export CSV** downloads a spreadsheet-ready file (`{project_id}_services_last_access.csv`) containing **14 structured columns**:
`project_id`, `platform`, `service_name`, `location`, `last_access_date`, `last_access_timestamp`, `days_since_last_access`, `url`, `last_deployed_at`, `latest_http_method`, `latest_http_status`, `latest_request_url`, `revision_or_version`, and `log_fetch_error`.
Once a dashboard scan completes, CSV export executes instantaneously from the loaded dataset; programmatic automation can also pull CSV or JSON directly via the REST API.

---

## 5. Key Business Workflows

### Workflow 1: Monthly Stale-Service Cleanup & Cost Optimization Audit
1. Open the dashboard and wait ~1 minute for all services to finish checking (progress bar closes automatically).
2. Click the **No Recent Access** KPI card (or set Access Status = `No Recent Access` and Sort Order = `Stale / Idle First`).
3. Spot-check high-priority candidates by clicking a row to inspect **Last Deployed** date, or switch **Log Scope** to `All Logs` to verify there is no hidden background worker activity.
4. Click **Export CSV** and share the filtered audit sheet with engineering/demo owners for 7-day decommissioning approval.

### Workflow 2: Pre-Meeting Customer Demo Health Check
1. Type the customer or demo name into **Search Services** (filters immediately as soon as discovery completes at ~2 seconds).
2. Confirm the service URL, most recent access timestamp, and whether the latest HTTP status badge is healthy (`2xx`/`3xx` green) or returning errors (`4xx` amber / `5xx` red).
3. Click **Open ↗** to smoke-test the live demo or **Logs** to inspect recent errors in Cloud Logging.

### Workflow 3: Cross-Project Portfolio Review
1. Enter a different GCP Project ID in the **GCP Project ID** input and press `Enter` (requires the application's service account to hold viewer permissions in the target project).
2. Adjust **Lookback Window** (e.g., `90 days` where extended log retention is enabled) and click **Export CSV** to archive a point-in-time usage snapshot.

---

## 6. Business Rules, Definitions & Governance Guardrails

| Term / Rule | Business Definition & Operational Behavior |
| --- | --- |
| **Accessed Recently** | At least one matching log entry exists within the selected lookback window (`now - lookback_days`). |
| **No Recent Access (Idle)** | Log scan completed for the service and zero matching log entries exist in the selected lookback window. |
| **Still Checking** | Service has been discovered in GCP, and its log batch is currently being queried. |
| **Days Since Last Access** | Whole calendar days (`>= 0`) elapsed between the latest log timestamp and the report generation time (`0` displays as *Today*). |
| **Log Retention Boundary** | Google Cloud's default `_Default` log bucket retains logs for **30 days**. Selecting 60, 90, or 365 days can only surface data older than 30 days if custom log retention is configured on the target GCP project. |
| **Read-Only Safety Guarantee** | The application holds strictly read-only visibility permissions for monitoring and **cannot** stop, modify, redeploy, or delete any Cloud Run or App Engine service. |
| **Access & Data Security** | Access to the web UI and API is restricted to authorized Google corporate users via **Identity-Aware Proxy (IAP)**. No service account credentials or secrets are ever sent to the browser. |
| **Partial Platform Availability** | If a target project uses only Cloud Run (or only App Engine), the dashboard still displays all available services and presents a non-blocking informational banner explaining the unavailable platform. |

---

## 7. Business Value & Suggested Next Enhancements

### Measurable Operational Impact
- **Audit Time Reduction**: Replaces manual multi-region console and log checks across 400+ services (typically 2–4 hours) with an automated ~1-minute self-service scan.
- **Immediate Decommissioning Visibility**: Surfaces actionable cleanup pools immediately (e.g., **153 of 428 services** in `pitchhubsmes` with no HTTP access over a 30-day window).
- **Zero-Friction Adoption**: Accessible directly via browser with corporate Google login—no `gcloud` CLI, IAM scripting, or Cloud Logging query expertise required for business or program leads.

### Recommended Phase 2 Enhancements
1. **Scheduled Governance Digests**: Automated weekly/monthly Slack or email summaries highlighting newly idle services (>30 or >60 days inactive).
2. **Owner & Cost Attribution**: Enrich each row with GCP resource labels (`owner`, `team`, `customer`, `cost-center`) and estimated monthly billing spend from Cloud Billing exports.
3. **Historical Activity Tracking**: Persist daily snapshots in BigQuery or Firestore so idle tracking extends beyond GCP's 30-day default log retention window.
4. **Decommissioning Approval Workflow**: Allow leads to mark services as *Exempt / Keep* or initiate owner-approved retirement tickets directly from the dashboard.
