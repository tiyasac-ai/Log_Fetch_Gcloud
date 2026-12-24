"""FastAPI service to discover Cloud Run & App Engine services and their last access dates."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
from datetime import datetime
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel, Field

from config import ConfigLoadError, load_config
from gcp_service import (
    AuthenticationError,
    ConfigurationError,
    DiscoveredService,
    GCPLogAccessAnalyzer,
    LogScope,
    Platform,
    ServiceAccessReport,
    SortOrder,
    is_finding_fixable,
    render_report_csv,
    to_utc_datetime,
)

APP_CONFIG = load_config()

logging.basicConfig(
    level=APP_CONFIG.log_level,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger(__name__)
if APP_CONFIG.config_file:
    logger.info("Loaded configuration from %s", APP_CONFIG.config_file)

DEFAULT_LOOKBACK_DAYS = APP_CONFIG.default_lookback_days
DASHBOARD_HTML_PATH = Path(__file__).resolve().parent / "templates" / "index.html"


class OutputFormat(str, Enum):
    JSON = "json"
    CSV = "csv"


class HealthResponse(BaseModel):
    status: str = "ok"
    service: str = "gcp-service-last-access"


class LatestLogResponse(BaseModel):
    timestamp: datetime
    log_name: str | None = None
    severity: str | None = None
    http_method: str | None = None
    http_status: int | None = None
    request_url: str | None = None
    revision_or_version: str | None = None


class VulnerabilityFindingResponse(BaseModel):
    id: str
    severity: str
    service_version: str
    package: str | None = None
    affected_version: str | None = None
    fixed_version: str | None = None
    fix_available: bool = False
    cvss_score: float | None = None
    source: str = "artifact_analysis"


class ServiceLastAccessItem(BaseModel):
    platform: Platform
    service_name: str
    location: str | None = None
    url: str | None = None
    last_access_date: str | None = Field(
        default=None,
        description="UTC date (YYYY-MM-DD) of the latest matching log entry, or null if none found in lookback window.",
    )
    last_access_timestamp: datetime | None = Field(
        default=None,
        description="Full UTC ISO-8601 timestamp of the latest matching log entry.",
    )
    days_since_last_access: int | None = Field(
        default=None,
        description="Whole days elapsed since the latest matching log entry.",
    )
    last_deployed_at: datetime | None = None
    deployed_by: str | None = Field(
        default=None,
        description="Principal/email that last deployed or modified the service.",
    )
    has_vulnerabilities: bool | None = Field(
        default=None,
        description="True if vulnerabilities were detected, False if scanned clean, null if scan unavailable/unscanned.",
    )
    vulnerability_count: int | None = Field(
        default=None,
        description="Total number of detected vulnerabilities across active service versions.",
    )
    fixable_vulnerability_count: int | None = Field(
        default=None,
        description="Number of detected vulnerabilities that have an identified fix available.",
    )
    unfixable_vulnerability_count: int | None = Field(
        default=None,
        description="Number of detected vulnerabilities with no fix currently identified.",
    )
    fix_availability: str | None = Field(
        default=None,
        description="Fix status for vulnerable services: 'all', 'partial', 'none', or null if clean/unscanned.",
    )
    vulnerable_versions: list[str] = Field(
        default_factory=list,
        description="Service revisions/versions affected by detected vulnerabilities.",
    )
    vulnerability_severity_counts: dict[str, int] = Field(default_factory=dict)
    vulnerability_scan_status: str | None = None
    vulnerabilities: list[VulnerabilityFindingResponse] = Field(default_factory=list)
    latest_log: LatestLogResponse | None = None
    log_fetch_error: str | None = None


class ReportSummaryResponse(BaseModel):
    total_services: int
    cloud_run_services: int
    app_engine_services: int
    services_with_recent_access: int
    services_without_recent_access: int
    services_with_vulnerabilities: int = 0
    total_vulnerabilities: int = 0
    services_with_fixes_available: int = 0
    services_without_fixes: int = 0


class ServiceLastAccessReportResponse(BaseModel):
    project_id: str
    generated_at: datetime
    lookback_days: int
    window_start: datetime
    log_scope: LogScope
    platforms_queried: list[Platform]
    summary: ReportSummaryResponse
    services: list[ServiceLastAccessItem]
    warnings: list[str] = Field(default_factory=list)


class CheckLogsServiceInput(BaseModel):
    platform: Platform
    service_name: str
    location: str | None = None
    url: str | None = None
    last_deployed_at: datetime | None = None
    deployed_by: str | None = None
    has_vulnerabilities: bool | None = None
    vulnerability_count: int | None = None
    fixable_vulnerability_count: int | None = None
    unfixable_vulnerability_count: int | None = None
    fix_availability: str | None = None
    vulnerable_versions: list[str] = Field(default_factory=list)
    vulnerability_severity_counts: dict[str, int] = Field(default_factory=dict)
    vulnerability_scan_status: str | None = None


class CheckLogsBatchRequest(BaseModel):
    project_id: str | None = None
    platform: Platform
    services: list[CheckLogsServiceInput] = Field(default_factory=list, max_length=100)
    lookback_days: int = Field(default=DEFAULT_LOOKBACK_DAYS, ge=1, le=3650)
    log_scope: LogScope = LogScope.REQUESTS
    include_latest_log: bool = True
    max_seconds: float = Field(default=10.0, ge=1.0, le=45.0)


class CheckVulnsServiceInput(BaseModel):
    platform: Platform
    service_name: str
    location: str | None = None
    url: str | None = None
    last_deployed_at: datetime | None = None
    deployed_by: str | None = None
    pending_revisions: list[str] = Field(default_factory=list)
    template_images: list[str] = Field(default_factory=list)
    active_versions: list[str] = Field(default_factory=list)


class CheckVulnsBatchRequest(BaseModel):
    project_id: str | None = None
    platform: Platform
    services: list[CheckVulnsServiceInput] = Field(default_factory=list, max_length=60)
    force_refresh: bool = False


app = FastAPI(
    title="GCP Service Last Access API",
    description=(
        "Discovers Google Cloud Run and App Engine services in a GCP project, "
        "fetches the latest logs from Cloud Logging, and reports each service's "
        "last access date."
    ),
    version="1.0.0",
)


@lru_cache(maxsize=1)
def get_analyzer() -> GCPLogAccessAnalyzer:
    return GCPLogAccessAnalyzer(config=APP_CONFIG)


def _to_response_model(
    report: ServiceAccessReport,
    *,
    include_latest_log: bool,
) -> ServiceLastAccessReportResponse:
    items: list[ServiceLastAccessItem] = []
    for svc in report.services:
        latest_log = None
        if include_latest_log and svc.latest_log is not None:
            latest_log = LatestLogResponse(
                timestamp=svc.latest_log.timestamp,
                log_name=svc.latest_log.log_name,
                severity=svc.latest_log.severity,
                http_method=svc.latest_log.http_method,
                http_status=svc.latest_log.http_status,
                request_url=svc.latest_log.request_url,
                revision_or_version=svc.latest_log.revision_or_version,
            )
        items.append(
            ServiceLastAccessItem(
                platform=svc.platform,
                service_name=svc.service_name,
                location=svc.location,
                url=svc.url,
                last_access_date=svc.last_access_date,
                last_access_timestamp=svc.last_access_timestamp,
                days_since_last_access=svc.days_since_last_access,
                last_deployed_at=svc.last_deployed_at,
                deployed_by=svc.deployed_by,
                has_vulnerabilities=svc.has_vulnerabilities,
                vulnerability_count=svc.vulnerability_count,
                fixable_vulnerability_count=svc.fixable_vulnerability_count,
                unfixable_vulnerability_count=svc.unfixable_vulnerability_count,
                fix_availability=svc.fix_availability,
                vulnerable_versions=list(svc.vulnerable_versions),
                vulnerability_severity_counts=dict(svc.vulnerability_severity_counts),
                vulnerability_scan_status=svc.vulnerability_scan_status,
                vulnerabilities=[
                    VulnerabilityFindingResponse(
                        id=f.id,
                        severity=f.severity,
                        service_version=f.service_version,
                        package=f.package,
                        affected_version=f.affected_version,
                        fixed_version=f.fixed_version,
                        fix_available=is_finding_fixable(f),
                        cvss_score=f.cvss_score,
                        source=f.source,
                    )
                    for f in svc.vulnerabilities
                ],
                latest_log=latest_log,
                log_fetch_error=svc.log_fetch_error,
            )
        )

    return ServiceLastAccessReportResponse(
        project_id=report.project_id,
        generated_at=report.generated_at,
        lookback_days=report.lookback_days,
        window_start=report.window_start,
        log_scope=report.log_scope,
        platforms_queried=report.platforms_queried,
        summary=ReportSummaryResponse(
            total_services=report.summary.total_services,
            cloud_run_services=report.summary.cloud_run_services,
            app_engine_services=report.summary.app_engine_services,
            services_with_recent_access=report.summary.services_with_recent_access,
            services_without_recent_access=report.summary.services_without_recent_access,
            services_with_vulnerabilities=report.summary.services_with_vulnerabilities,
            total_vulnerabilities=report.summary.total_vulnerabilities,
            services_with_fixes_available=report.summary.services_with_fixes_available,
            services_without_fixes=report.summary.services_without_fixes,
        ),
        services=items,
        warnings=report.warnings,
    )


async def _execute_report(
    *,
    analyzer: GCPLogAccessAnalyzer,
    project_id: str | None,
    platforms: list[Platform],
    regions: list[str] | None,
    lookback_days: int,
    log_scope: LogScope,
    sort_by: SortOrder,
    include_latest_log: bool,
    output_format: OutputFormat,
) -> ServiceLastAccessReportResponse | Response:
    try:
        report = await asyncio.to_thread(
            analyzer.get_services_last_access,
            project_id=project_id,
            platforms=platforms,
            regions=regions,
            lookback_days=lookback_days,
            log_scope=log_scope,
            sort_by=sort_by,
        )
    except (ConfigurationError, ConfigLoadError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Unexpected error generating last-access report")
        raise HTTPException(
            status_code=500,
            detail=f"Failed to generate service last-access report: {exc}",
        ) from exc

    if output_format == OutputFormat.CSV:
        csv_body = render_report_csv(report)
        filename = f"{report.project_id}_services_last_access.csv"
        return Response(
            content=csv_body,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    return _to_response_model(report, include_latest_log=include_latest_log)


@app.get("/", response_class=HTMLResponse, tags=["ui"], summary="Interactive service last-access dashboard")
@app.get("/dashboard", response_class=HTMLResponse, tags=["ui"], include_in_schema=False)
async def dashboard() -> HTMLResponse:
    if not DASHBOARD_HTML_PATH.is_file():
        raise HTTPException(status_code=404, detail="Dashboard template not found.")
    return HTMLResponse(content=DASHBOARD_HTML_PATH.read_text(encoding="utf-8"))


@app.get("/favicon.ico", include_in_schema=False)
async def favicon() -> Response:
    return Response(status_code=204)


@app.get("/api/v1/info", tags=["meta"])
async def api_info() -> dict[str, object]:
    return {
        "service": "GCP Service Last Access API",
        "dashboard": "/",
        "docs": "/docs",
        "endpoints": {
            "health": "/health",
            "config_summary": "/api/v1/config-summary",
            "discover_services": "/api/v1/services/discover",
            "check_vulnerabilities_batch": "/api/v1/services/check-vulnerabilities",
            "check_logs_batch": "/api/v1/services/check-logs",
            "all_services": "/api/v1/services/last-access",
            "stream_services": "/api/v1/services/last-access/stream",
            "cloud_run_only": "/api/v1/services/cloud-run/last-access",
            "app_engine_only": "/api/v1/services/app-engine/last-access",
        },
    }


@app.get("/api/v1/config-summary", tags=["meta"])
async def config_summary() -> dict[str, object]:
    """Return non-secret default configuration values for the web UI."""
    return {
        "project_id": APP_CONFIG.project_id,
        "default_lookback_days": APP_CONFIG.default_lookback_days,
        "cloud_run_regions": APP_CONFIG.cloud_run_regions or [],
    }


@app.get("/health", response_model=HealthResponse, tags=["meta"])
async def health() -> HealthResponse:
    return HealthResponse()


@app.get(
    "/api/v1/services/last-access",
    response_model=ServiceLastAccessReportResponse,
    responses={200: {"content": {"text/csv": {}}}},
    tags=["services"],
    summary="List Cloud Run & App Engine services with their last access dates",
)
async def get_all_services_last_access(
    project_id: Annotated[
        str | None,
        Query(
            description="Target GCP project ID. Defaults to project_id in config.json, GOOGLE_CLOUD_PROJECT, or credentials/ADC."
        ),
    ] = None,
    platforms: Annotated[
        list[Platform] | None,
        Query(
            description="Platforms to query (repeat param for multiple). Defaults to both cloud_run and app_engine."
        ),
    ] = None,
    regions: Annotated[
        list[str] | None,
        Query(
            description="Optional Cloud Run regions (comma-separated or repeated, e.g. us-central1,europe-west1)."
        ),
    ] = None,
    lookback_days: Annotated[
        int,
        Query(
            ge=1,
            le=3650,
            description="How many days back to search Cloud Logging (default bucket retention is usually 30 days).",
        ),
    ] = DEFAULT_LOOKBACK_DAYS,
    log_scope: Annotated[
        LogScope,
        Query(
            description="'requests' inspects HTTP access logs only; 'all' inspects any log entry for each service."
        ),
    ] = LogScope.REQUESTS,
    sort_by: Annotated[
        SortOrder,
        Query(description="Sort order for returned services."),
    ] = SortOrder.LAST_ACCESS_DESC,
    include_latest_log: Annotated[
        bool,
        Query(description="Include HTTP method/status/URL details from the latest log entry."),
    ] = True,
    format: Annotated[
        OutputFormat,
        Query(description="Response format: 'json' (default) or downloadable 'csv'."),
    ] = OutputFormat.JSON,
    analyzer: GCPLogAccessAnalyzer = Depends(get_analyzer),
) -> ServiceLastAccessReportResponse | Response:
    selected_platforms = platforms or [Platform.CLOUD_RUN, Platform.APP_ENGINE]
    return await _execute_report(
        analyzer=analyzer,
        project_id=project_id,
        platforms=selected_platforms,
        regions=regions,
        lookback_days=lookback_days,
        log_scope=log_scope,
        sort_by=sort_by,
        include_latest_log=include_latest_log,
        output_format=format,
    )


@app.get(
    "/api/v1/services/last-access/stream",
    tags=["services"],
    summary="Stream Cloud Run & App Engine services and last access dates incrementally (SSE)",
)
async def stream_all_services_last_access(
    request: Request,
    project_id: Annotated[str | None, Query()] = None,
    platforms: Annotated[list[Platform] | None, Query()] = None,
    regions: Annotated[list[str] | None, Query()] = None,
    lookback_days: Annotated[int, Query(ge=1, le=3650)] = DEFAULT_LOOKBACK_DAYS,
    log_scope: Annotated[LogScope, Query()] = LogScope.REQUESTS,
    sort_by: Annotated[SortOrder, Query()] = SortOrder.LAST_ACCESS_DESC,
    include_latest_log: Annotated[bool, Query()] = True,
    analyzer: GCPLogAccessAnalyzer = Depends(get_analyzer),
) -> StreamingResponse:
    selected_platforms = platforms or [Platform.CLOUD_RUN, Platform.APP_ENGINE]
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[tuple[str, dict[str, Any]] | None] = asyncio.Queue()
    cancel_event = threading.Event()

    def emit(event_name: str, payload: dict[str, Any]) -> None:
        if not cancel_event.is_set():
            loop.call_soon_threadsafe(queue.put_nowait, (event_name, payload))

    def worker() -> None:
        try:
            analyzer.stream_services_last_access(
                project_id=project_id,
                platforms=selected_platforms,
                regions=regions,
                lookback_days=lookback_days,
                log_scope=log_scope,
                sort_by=sort_by,
                include_latest_log=include_latest_log,
                emit=emit,
                cancel_event=cancel_event,
            )
        except (ConfigurationError, ConfigLoadError, AuthenticationError) as exc:
            emit("error", {"detail": str(exc)})
        except Exception as exc:
            logger.exception("Unexpected error during streaming last-access report")
            emit("error", {"detail": f"Failed to stream service last-access report: {exc}"})
        finally:
            loop.call_soon_threadsafe(queue.put_nowait, None)

    worker_thread = threading.Thread(target=worker, daemon=True)
    worker_thread.start()

    async def event_generator():
        try:
            while True:
                if await request.is_disconnected():
                    cancel_event.set()
                    break
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=15.0)
                except asyncio.TimeoutError:
                    # Keep SSE connection alive across slow GCP API calls.
                    yield ": keepalive\n\n"
                    continue
                if item is None:
                    break
                event_name, payload = item
                yield f"event: {event_name}\ndata: {json.dumps(payload, default=str)}\n\n"
        finally:
            cancel_event.set()

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.get(
    "/api/v1/services/discover",
    tags=["services"],
    summary="Discover Cloud Run & App Engine services quickly without fetching logs",
)
async def discover_all_services(
    project_id: Annotated[str | None, Query()] = None,
    platforms: Annotated[list[Platform] | None, Query()] = None,
    regions: Annotated[list[str] | None, Query()] = None,
    lookback_days: Annotated[int, Query(ge=1, le=3650)] = DEFAULT_LOOKBACK_DAYS,
    log_scope: Annotated[LogScope, Query()] = LogScope.REQUESTS,
    fast: Annotated[
        bool,
        Query(
            description="When true, skip inline revision/version metadata and vulnerability scans for immediate rendering."
        ),
    ] = False,
    analyzer: GCPLogAccessAnalyzer = Depends(get_analyzer),
) -> dict[str, Any]:
    selected_platforms = platforms or [Platform.CLOUD_RUN, Platform.APP_ENGINE]
    try:
        return await asyncio.to_thread(
            analyzer.discover_services,
            project_id=project_id,
            platforms=selected_platforms,
            regions=regions,
            lookback_days=lookback_days,
            log_scope=log_scope,
            fast=fast,
        )
    except (ConfigurationError, ConfigLoadError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Unexpected error discovering GCP services")
        raise HTTPException(
            status_code=500,
            detail=f"Failed to discover GCP services: {exc}",
        ) from exc


@app.post(
    "/api/v1/services/check-vulnerabilities",
    tags=["services"],
    summary="Resolve vulnerability findings and fix availability for a batch of services",
)
async def check_services_vulnerabilities_batch(
    payload: CheckVulnsBatchRequest,
    analyzer: GCPLogAccessAnalyzer = Depends(get_analyzer),
) -> dict[str, Any]:
    discovered_batch = [
        DiscoveredService(
            platform=payload.platform,
            service_name=item.service_name,
            location=item.location,
            url=item.url,
            last_deployed_at=to_utc_datetime(item.last_deployed_at),
            deployed_by=item.deployed_by,
            pending_revisions=tuple(item.pending_revisions[:5]),
            template_images=tuple(item.template_images[:10]),
            active_versions=tuple(item.active_versions[:5]),
        )
        for item in payload.services
    ]
    try:
        return await asyncio.to_thread(
            analyzer.check_services_vulnerabilities_batch,
            project_id=payload.project_id,
            platform=payload.platform,
            services=discovered_batch,
            force_refresh=payload.force_refresh,
        )
    except (ConfigurationError, ConfigLoadError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Unexpected error checking batch service vulnerabilities")
        raise HTTPException(
            status_code=500,
            detail=f"Failed to check service vulnerabilities: {exc}",
        ) from exc


@app.post(
    "/api/v1/services/check-logs",
    tags=["services"],
    summary="Check latest Cloud Logging entries for a batch of services (App Engine friendly)",
)
async def check_services_logs_batch(
    payload: CheckLogsBatchRequest,
    analyzer: GCPLogAccessAnalyzer = Depends(get_analyzer),
) -> dict[str, Any]:
    discovered_batch = [
        DiscoveredService(
            platform=payload.platform,
            service_name=item.service_name,
            location=item.location,
            url=item.url,
            last_deployed_at=to_utc_datetime(item.last_deployed_at),
            deployed_by=item.deployed_by,
            has_vulnerabilities=item.has_vulnerabilities,
            vulnerability_count=item.vulnerability_count,
            fixable_vulnerability_count=item.fixable_vulnerability_count,
            unfixable_vulnerability_count=item.unfixable_vulnerability_count,
            fix_availability=item.fix_availability,
            vulnerable_versions=tuple(item.vulnerable_versions),
            vulnerability_severity_counts=dict(item.vulnerability_severity_counts),
            vulnerability_scan_status=item.vulnerability_scan_status,
        )
        for item in payload.services
    ]
    try:
        return await asyncio.to_thread(
            analyzer.check_services_logs_step,
            project_id=payload.project_id,
            platform=payload.platform,
            services=discovered_batch,
            lookback_days=payload.lookback_days,
            log_scope=payload.log_scope,
            include_latest_log=payload.include_latest_log,
            max_seconds=payload.max_seconds,
        )
    except (ConfigurationError, ConfigLoadError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Unexpected error checking batch service logs")
        raise HTTPException(
            status_code=500,
            detail=f"Failed to check service logs: {exc}",
        ) from exc


@app.get(
    "/api/v1/services/cloud-run/last-access",
    response_model=ServiceLastAccessReportResponse,
    responses={200: {"content": {"text/csv": {}}}},
    tags=["services"],
    summary="List Cloud Run services with their last access dates",
)
async def get_cloud_run_last_access(
    project_id: Annotated[str | None, Query()] = None,
    regions: Annotated[list[str] | None, Query()] = None,
    lookback_days: Annotated[int, Query(ge=1, le=3650)] = DEFAULT_LOOKBACK_DAYS,
    log_scope: Annotated[LogScope, Query()] = LogScope.REQUESTS,
    sort_by: Annotated[SortOrder, Query()] = SortOrder.LAST_ACCESS_DESC,
    include_latest_log: Annotated[bool, Query()] = True,
    format: Annotated[OutputFormat, Query()] = OutputFormat.JSON,
    analyzer: GCPLogAccessAnalyzer = Depends(get_analyzer),
) -> ServiceLastAccessReportResponse | Response:
    return await _execute_report(
        analyzer=analyzer,
        project_id=project_id,
        platforms=[Platform.CLOUD_RUN],
        regions=regions,
        lookback_days=lookback_days,
        log_scope=log_scope,
        sort_by=sort_by,
        include_latest_log=include_latest_log,
        output_format=format,
    )


@app.get(
    "/api/v1/services/app-engine/last-access",
    response_model=ServiceLastAccessReportResponse,
    responses={200: {"content": {"text/csv": {}}}},
    tags=["services"],
    summary="List App Engine services with their last access dates",
)
async def get_app_engine_last_access(
    project_id: Annotated[str | None, Query()] = None,
    lookback_days: Annotated[int, Query(ge=1, le=3650)] = DEFAULT_LOOKBACK_DAYS,
    log_scope: Annotated[LogScope, Query()] = LogScope.REQUESTS,
    sort_by: Annotated[SortOrder, Query()] = SortOrder.LAST_ACCESS_DESC,
    include_latest_log: Annotated[bool, Query()] = True,
    format: Annotated[OutputFormat, Query()] = OutputFormat.JSON,
    analyzer: GCPLogAccessAnalyzer = Depends(get_analyzer),
) -> ServiceLastAccessReportResponse | Response:
    return await _execute_report(
        analyzer=analyzer,
        project_id=project_id,
        platforms=[Platform.APP_ENGINE],
        regions=None,
        lookback_days=lookback_days,
        log_scope=log_scope,
        sort_by=sort_by,
        include_latest_log=include_latest_log,
        output_format=format,
    )


if __name__ == "__main__":
    import uvicorn

    port = int(os.getenv("PORT") or "8080")
    uvicorn.run("app:app", host="0.0.0.0", port=port)
