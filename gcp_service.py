"""GCP service discovery and Cloud Logging last-access analyzer.

Discovers Cloud Run and App Engine services in a Google Cloud project and
queries Cloud Logging for each service's latest access/request log entry to
determine its last access date.
"""

from __future__ import annotations

import csv
import io
import logging
import os
import random
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from config import AppConfig, load_config

logger = logging.getLogger(__name__)

# Standard GCP project ID constraints: 6-30 chars, lowercase letters, digits, hyphens.
_PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_REGION_RE = re.compile(r"^[a-z]+-[a-z]+[0-9]+$")
_CLOUD_RUN_SERVICE_PATH_RE = re.compile(
    r"^projects/[^/]+/locations/(?P<location>[^/]+)/services/(?P<service>[^/]+)$"
)

# Official GCP App Engine Standard End-of-Support (EOS) dates.
# Runtimes past EOS no longer receive automated Google security patches.
APP_ENGINE_RUNTIME_EOS_DATES: dict[str, date] = {
    "python27": date(2024, 1, 30),
    "python37": date(2024, 1, 30),
    "python38": date(2024, 10, 14),
    "python39": date(2025, 10, 5),
    "python310": date(2026, 10, 4),
    "nodejs8": date(2024, 1, 30),
    "nodejs10": date(2024, 1, 30),
    "nodejs12": date(2024, 1, 30),
    "nodejs14": date(2024, 1, 30),
    "nodejs16": date(2024, 1, 30),
    "nodejs18": date(2025, 4, 30),
    "nodejs20": date(2026, 4, 30),
    "java8": date(2024, 1, 30),
    "java8g": date(2024, 1, 30),
    "java11": date(2026, 10, 31),
    "go111": date(2024, 1, 30),
    "go112": date(2024, 1, 30),
    "go113": date(2024, 1, 30),
    "go114": date(2024, 1, 30),
    "go115": date(2024, 1, 30),
    "go116": date(2024, 1, 30),
    "go118": date(2024, 1, 30),
    "go119": date(2024, 1, 30),
    "go120": date(2025, 1, 31),
    "go121": date(2025, 8, 31),
    "go122": date(2026, 7, 28),
    "php55": date(2024, 1, 30),
    "php72": date(2024, 1, 30),
    "php73": date(2024, 1, 30),
    "php74": date(2024, 1, 30),
    "php81": date(2025, 12, 31),
    "ruby25": date(2024, 1, 30),
    "ruby26": date(2024, 1, 30),
    "ruby27": date(2024, 1, 30),
    "ruby30": date(2024, 3, 31),
    "ruby31": date(2025, 3, 31),
    "ruby32": date(2026, 3, 31),
}

_SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "MINIMAL": 4,
    "UNKNOWN": 5,
}
_MAX_STORED_VULN_FINDINGS = 50

# Fallback list of GCP Cloud Run regions used if both the wildcard (`locations/-`)
# query and the dynamic locations endpoint are unavailable.
DEFAULT_CLOUD_RUN_REGIONS: tuple[str, ...] = (
    "africa-south1",
    "asia-east1",
    "asia-east2",
    "asia-northeast1",
    "asia-northeast2",
    "asia-northeast3",
    "asia-south1",
    "asia-south2",
    "asia-southeast1",
    "asia-southeast2",
    "australia-southeast1",
    "australia-southeast2",
    "europe-central2",
    "europe-north1",
    "europe-southwest1",
    "europe-west1",
    "europe-west2",
    "europe-west3",
    "europe-west4",
    "europe-west6",
    "europe-west8",
    "europe-west9",
    "europe-west10",
    "europe-west12",
    "me-central1",
    "me-central2",
    "me-west1",
    "northamerica-northeast1",
    "northamerica-northeast2",
    "southamerica-east1",
    "southamerica-west1",
    "us-central1",
    "us-east1",
    "us-east4",
    "us-east5",
    "us-south1",
    "us-west1",
    "us-west2",
    "us-west3",
    "us-west4",
)


class Platform(str, Enum):
    CLOUD_RUN = "cloud_run"
    APP_ENGINE = "app_engine"


class LogScope(str, Enum):
    REQUESTS = "requests"
    ALL = "all"


class SortOrder(str, Enum):
    LAST_ACCESS_DESC = "last_access_desc"
    LAST_ACCESS_ASC = "last_access_asc"
    NAME = "name"


class ConfigurationError(ValueError):
    """Raised when required GCP configuration or request input is invalid."""


class AuthenticationError(RuntimeError):
    """Raised when Google Cloud credentials cannot be resolved."""


@dataclass(frozen=True)
class VulnerabilityFinding:
    id: str
    severity: str
    service_version: str
    package: str | None = None
    affected_version: str | None = None
    fixed_version: str | None = None
    cvss_score: float | None = None
    source: str = "artifact_analysis"


@dataclass(frozen=True)
class VersionScanTarget:
    """Internal representation of a deployed revision/version for vulnerability scanning."""

    service_version: str
    image_uri: str | None = None
    runtime: str | None = None


@dataclass(frozen=True)
class DiscoveredService:
    platform: Platform
    service_name: str
    location: str | None = None
    url: str | None = None
    resource_name: str | None = None
    last_deployed_at: datetime | None = None
    deployed_by: str | None = None
    has_vulnerabilities: bool | None = None
    vulnerability_count: int | None = None
    vulnerable_versions: tuple[str, ...] = ()
    vulnerability_severity_counts: dict[str, int] = field(default_factory=dict)
    vulnerability_scan_status: str | None = None
    vulnerabilities: tuple[VulnerabilityFinding, ...] = ()
    version_targets: tuple[VersionScanTarget, ...] = ()


@dataclass(frozen=True)
class LatestLogSummary:
    timestamp: datetime
    log_name: str | None = None
    severity: str | None = None
    http_method: str | None = None
    http_status: int | None = None
    request_url: str | None = None
    revision_or_version: str | None = None


@dataclass(frozen=True)
class ServiceAccessRecord:
    platform: Platform
    service_name: str
    location: str | None
    url: str | None
    last_access_date: str | None
    last_access_timestamp: datetime | None
    days_since_last_access: int | None
    last_deployed_at: datetime | None = None
    deployed_by: str | None = None
    has_vulnerabilities: bool | None = None
    vulnerability_count: int | None = None
    vulnerable_versions: tuple[str, ...] = ()
    vulnerability_severity_counts: dict[str, int] = field(default_factory=dict)
    vulnerability_scan_status: str | None = None
    vulnerabilities: tuple[VulnerabilityFinding, ...] = ()
    latest_log: LatestLogSummary | None = None
    log_fetch_error: str | None = None


@dataclass(frozen=True)
class AccessReportSummary:
    total_services: int
    cloud_run_services: int
    app_engine_services: int
    services_with_recent_access: int
    services_without_recent_access: int
    services_with_vulnerabilities: int = 0
    total_vulnerabilities: int = 0


@dataclass(frozen=True)
class ServiceAccessReport:
    project_id: str
    generated_at: datetime
    lookback_days: int
    window_start: datetime
    log_scope: LogScope
    platforms_queried: list[Platform]
    summary: AccessReportSummary
    services: list[ServiceAccessRecord]
    warnings: list[str] = field(default_factory=list)


def validate_project_id(project_id: str) -> str:
    cleaned = project_id.strip()
    if not _PROJECT_ID_RE.match(cleaned):
        raise ConfigurationError(
            f"Invalid GCP project_id '{project_id}'. Expected 6-30 lowercase "
            "letters, digits, or hyphens starting with a letter."
        )
    return cleaned


def parse_regions_input(regions: Sequence[str] | str | None) -> list[str] | None:
    """Parse comma-separated or repeated region parameters into validated regions."""
    if regions is None:
        return None
    raw_items: list[str] = []
    if isinstance(regions, str):
        raw_items = [part.strip() for part in regions.split(",") if part.strip()]
    else:
        for item in regions:
            raw_items.extend(part.strip() for part in item.split(",") if part.strip())

    if not raw_items:
        return None

    deduped: list[str] = []
    seen: set[str] = set()
    for region in raw_items:
        if not _REGION_RE.match(region):
            raise ConfigurationError(
                f"Invalid GCP region '{region}'. Expected format like 'us-central1'."
            )
        if region not in seen:
            seen.add(region)
            deduped.append(region)
    return deduped


def load_gcp_credentials(
    credentials_path: str | None = None,
    *,
    fallback_quota_project_id: str | None = None,
) -> tuple[Any | None, str | None]:
    """Load GCP credentials from a configured file path, or fall back to ADC.

    Supports Service Account keys, Authorized User ADC files (from
    ``gcloud auth application-default login``), Impersonated Service Account
    configs, and External Account credentials.

    Returns a tuple of ``(credentials, detected_project_id)``.
    """
    if credentials_path:
        path = Path(credentials_path)
        if not path.is_file():
            raise AuthenticationError(
                f"Configured google_application_credentials file not found: {path}"
            )
        try:
            import google.auth
            from google.auth.exceptions import DefaultCredentialsError
        except ImportError as exc:
            raise AuthenticationError(
                "google-auth is required to load google_application_credentials."
            ) from exc

        try:
            credentials, cred_project = google.auth.load_credentials_from_file(
                str(path),
                default_scopes=["https://www.googleapis.com/auth/cloud-platform"],
            )
            # Impersonated service account ADC files do not store scopes; ensure
            # cloud-platform scope is attached when credentials require scoping.
            if getattr(credentials, "requires_scopes", False) and hasattr(credentials, "with_scopes"):
                credentials = credentials.with_scopes(
                    ["https://www.googleapis.com/auth/cloud-platform"]
                )
            # Authorized User ADC credentials require a quota_project_id for Cloud Run /
            # App Engine / Logging APIs. Fall back to config.json project_id if unset.
            if (
                fallback_quota_project_id
                and getattr(credentials, "quota_project_id", None) is None
                and hasattr(credentials, "with_quota_project")
                and credentials.__class__.__module__.startswith("google.oauth2.credentials")
            ):
                credentials = credentials.with_quota_project(fallback_quota_project_id)
            return credentials, cred_project
        except (DefaultCredentialsError, ValueError, OSError) as exc:
            raise AuthenticationError(
                f"Failed to load GCP credentials from '{path}': {exc}"
            ) from exc

    return None, None


def resolve_project_id(
    explicit_project_id: str | None = None,
    *,
    config: AppConfig | None = None,
    credentials_project_id: str | None = None,
) -> str:
    """Resolve the target GCP project ID from request param, config.json, env vars, or credentials/ADC."""
    cfg = config if config is not None else load_config()
    candidate = (
        explicit_project_id
        or cfg.project_id
        or credentials_project_id
        or os.getenv("GOOGLE_CLOUD_PROJECT")
        or os.getenv("GCP_PROJECT")
        or os.getenv("GCLOUD_PROJECT")
    )
    if candidate:
        return validate_project_id(candidate)

    try:
        import google.auth
        from google.auth.exceptions import DefaultCredentialsError
    except ImportError as exc:
        raise ConfigurationError(
            "project_id was not provided and google-auth is not installed. "
            "Set 'project_id' in config.json, pass ?project_id=<id>, or set GOOGLE_CLOUD_PROJECT."
        ) from exc

    if cfg.google_application_credentials:
        _, file_project = load_gcp_credentials(cfg.google_application_credentials)
        if file_project:
            return validate_project_id(file_project)

    try:
        _, adc_project = google.auth.default()
    except DefaultCredentialsError as exc:
        raise AuthenticationError(
            "Could not load Google Cloud Application Default Credentials. "
            "Set 'google_application_credentials' in config.json, run "
            "'gcloud auth application-default login', or attach a service account when deployed."
        ) from exc

    if not adc_project:
        raise ConfigurationError(
            "Unable to determine GCP project ID automatically. "
            "Set 'project_id' in config.json, pass ?project_id=<id>, or set GOOGLE_CLOUD_PROJECT."
        )
    return validate_project_id(adc_project)


def escape_filter_value(value: str) -> str:
    """Escape backslashes and double quotes for Cloud Logging filter literals."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def to_utc_datetime(value: Any) -> datetime | None:
    """Normalize a datetime or protobuf Timestamp into a timezone-aware UTC datetime."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if hasattr(value, "ToDatetime"):
        dt = value.ToDatetime()
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    return None


def format_rfc3339_utc(dt: datetime) -> str:
    utc_dt = to_utc_datetime(dt)
    assert utc_dt is not None
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def build_batch_log_filter(
    project_id: str,
    platform: Platform,
    services: Sequence[DiscoveredService],
    window_start: datetime,
    log_scope: LogScope = LogScope.REQUESTS,
) -> str:
    """Build a single Cloud Logging filter matching a batch of services on one platform."""
    if not services:
        raise ConfigurationError("Cannot build batch log filter for an empty service list.")

    escaped_project = escape_filter_value(project_id)
    cutoff_rfc3339 = format_rfc3339_utc(window_start)
    clauses: list[str] = [f'timestamp >= "{cutoff_rfc3339}"']

    if platform == Platform.CLOUD_RUN:
        clauses.append('resource.type="cloud_run_revision"')
        if log_scope == LogScope.REQUESTS:
            clauses.append(
                f'logName="projects/{escaped_project}/logs/run.googleapis.com%2Frequests"'
            )

        by_location: dict[str | None, list[str]] = {}
        for svc in services:
            by_location.setdefault(svc.location, []).append(svc.service_name)

        loc_clauses: list[str] = []
        for location, names in by_location.items():
            unique_names = list(dict.fromkeys(names))
            name_expr = " OR ".join(
                f'resource.labels.service_name="{escape_filter_value(name)}"'
                for name in unique_names
            )
            if len(unique_names) > 1:
                name_expr = f"({name_expr})"

            if location:
                escaped_loc = escape_filter_value(location)
                loc_clauses.append(f'(resource.labels.location="{escaped_loc}" AND {name_expr})')
            else:
                loc_clauses.append(name_expr)

        if len(loc_clauses) == 1:
            clauses.append(loc_clauses[0])
        else:
            clauses.append(f"({' OR '.join(loc_clauses)})")

    elif platform == Platform.APP_ENGINE:
        clauses.append('resource.type="gae_app"')
        if log_scope == LogScope.REQUESTS:
            clauses.append(
                "("
                f'logName="projects/{escaped_project}/logs/appengine.googleapis.com%2Frequest_log"'
                " OR "
                f'logName="projects/{escaped_project}/logs/appengine.googleapis.com%2Fnginx.request"'
                ")"
            )

        unique_names = list(dict.fromkeys(svc.service_name for svc in services))
        mod_expr = " OR ".join(
            f'resource.labels.module_id="{escape_filter_value(name)}"'
            for name in unique_names
        )
        clauses.append(f"({mod_expr})" if len(unique_names) > 1 else mod_expr)
    else:
        raise ConfigurationError(f"Unsupported platform: {platform}")

    return " AND ".join(clauses)


def _service_lookup_key(
    platform: Platform,
    service_name: str,
    location: str | None = None,
) -> tuple[Platform, str, str]:
    """Canonical lookup key for matching a Cloud Logging entry back to a discovered service."""
    if platform == Platform.CLOUD_RUN:
        return (Platform.CLOUD_RUN, location or "", service_name)
    return (Platform.APP_ENGINE, "", service_name)


def _extract_entry_service_key(entry: Any, platform: Platform) -> tuple[Platform, str, str] | None:
    """Extract the canonical service lookup key from a Cloud Logging entry."""
    resource = getattr(entry, "resource", None)
    labels = getattr(resource, "labels", None) or {}
    if platform == Platform.CLOUD_RUN:
        service_name = labels.get("service_name")
        if not service_name:
            return None
        return _service_lookup_key(Platform.CLOUD_RUN, str(service_name), labels.get("location"))

    service_name = labels.get("module_id") or labels.get("service_id")
    if not service_name:
        return None
    return _service_lookup_key(Platform.APP_ENGINE, str(service_name))


def build_log_filter(
    project_id: str,
    service: DiscoveredService,
    window_start: datetime,
    log_scope: LogScope = LogScope.REQUESTS,
) -> str:
    """Build a Cloud Logging filter targeting a specific Cloud Run or App Engine service."""
    escaped_project = escape_filter_value(project_id)
    escaped_service = escape_filter_value(service.service_name)
    cutoff_rfc3339 = format_rfc3339_utc(window_start)

    clauses: list[str] = [f'timestamp >= "{cutoff_rfc3339}"']

    if service.platform == Platform.CLOUD_RUN:
        clauses.append('resource.type="cloud_run_revision"')
        clauses.append(f'resource.labels.service_name="{escaped_service}"')
        if service.location:
            escaped_location = escape_filter_value(service.location)
            clauses.append(f'resource.labels.location="{escaped_location}"')
        if log_scope == LogScope.REQUESTS:
            clauses.append(
                f'logName="projects/{escaped_project}/logs/run.googleapis.com%2Frequests"'
            )
    elif service.platform == Platform.APP_ENGINE:
        clauses.append('resource.type="gae_app"')
        clauses.append(f'resource.labels.module_id="{escaped_service}"')
        if log_scope == LogScope.REQUESTS:
            clauses.append(
                "("
                f'logName="projects/{escaped_project}/logs/appengine.googleapis.com%2Frequest_log"'
                " OR "
                f'logName="projects/{escaped_project}/logs/appengine.googleapis.com%2Fnginx.request"'
                ")"
            )
    else:
        raise ConfigurationError(f"Unsupported platform: {service.platform}")

    return " AND ".join(clauses)


def _safe_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def extract_latest_log_summary(entry: Any, platform: Platform) -> LatestLogSummary | None:
    """Extract normalized access timestamp and HTTP metadata from a Cloud Logging entry."""
    if entry is None:
        return None

    timestamp = to_utc_datetime(getattr(entry, "timestamp", None))
    if timestamp is None:
        return None

    log_name = getattr(entry, "log_name", None)
    severity = getattr(entry, "severity", None)
    http_request = getattr(entry, "http_request", None)
    payload = getattr(entry, "payload", None)
    resource = getattr(entry, "resource", None)
    resource_labels = getattr(resource, "labels", None) or {}

    http_method: str | None = None
    http_status: int | None = None
    request_url: str | None = None

    if isinstance(http_request, dict) and http_request:
        http_method = http_request.get("requestMethod") or http_request.get("request_method")
        http_status = _safe_int(http_request.get("status"))
        request_url = http_request.get("requestUrl") or http_request.get("request_url")

    # App Engine Standard RequestLog stores HTTP fields inside protoPayload / payload dict.
    if isinstance(payload, dict):
        if not http_method:
            http_method = payload.get("method")
        if http_status is None:
            http_status = _safe_int(payload.get("status"))
        if not request_url:
            resource_path = payload.get("resource")
            host = payload.get("host")
            if host and resource_path:
                request_url = f"https://{host}{resource_path}"
            elif resource_path:
                request_url = str(resource_path)

    if platform == Platform.CLOUD_RUN:
        revision_or_version = resource_labels.get("revision_name")
    else:
        revision_or_version = resource_labels.get("version_id")
        if not revision_or_version and isinstance(payload, dict):
            revision_or_version = payload.get("versionId")

    return LatestLogSummary(
        timestamp=timestamp,
        log_name=str(log_name) if log_name else None,
        severity=str(severity) if severity else None,
        http_method=str(http_method) if http_method else None,
        http_status=http_status,
        request_url=str(request_url) if request_url else None,
        revision_or_version=str(revision_or_version) if revision_or_version else None,
    )


def parse_cloud_run_service_name(full_name: str) -> tuple[str | None, str]:
    """Extract (location, service_name) from projects/{p}/locations/{loc}/services/{name}."""
    match = _CLOUD_RUN_SERVICE_PATH_RE.match(full_name or "")
    if match:
        return match.group("location"), match.group("service")
    parts = [part for part in (full_name or "").split("/") if part]
    return None, parts[-1] if parts else full_name


def _is_retryable_gcp_error(exc: Exception) -> bool:
    """Detect transient GCP rate-limit / server errors without hard-requiring google.api_core."""
    class_name = exc.__class__.__name__
    if class_name in {"ResourceExhausted", "ServiceUnavailable", "DeadlineExceeded", "TooManyRequests"}:
        return True
    code = getattr(exc, "code", None)
    if callable(code):
        try:
            code = code()
        except Exception:
            code = None
    return code in {429, 503, 504}


def _is_wildcard_unsupported_error(exc: Exception) -> bool:
    class_name = exc.__class__.__name__
    if class_name in {"InvalidArgument", "FailedPrecondition", "Unimplemented"}:
        return True
    code = getattr(exc, "code", None)
    if callable(code):
        try:
            code = code()
        except Exception:
            code = None
    return code in {400, 501}


class _RateLimiter:
    """Thread-safe token bucket to keep GCP API calls fast on bursts and within per-minute quotas."""

    def __init__(
        self,
        min_interval_seconds: float,
        *,
        burst_capacity: int = 12,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._min_interval = max(0.0, min_interval_seconds)
        self._capacity = float(max(1, burst_capacity))
        self._tokens = self._capacity
        self._last_refill = time.monotonic()
        self._sleep_fn = sleep_fn
        self._lock = threading.Lock()

    def wait(self) -> None:
        if self._min_interval <= 0.0:
            return
        with self._lock:
            now = time.monotonic()
            elapsed = max(0.0, now - self._last_refill)
            self._last_refill = now
            self._tokens = min(self._capacity, self._tokens + (elapsed / self._min_interval))
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                delay = 0.0
            else:
                needed = 1.0 - self._tokens
                delay = needed * self._min_interval
                self._tokens = 0.0
                self._last_refill = now + delay
        if delay > 0.0:
            self._sleep_fn(delay)


def _is_rate_limit_error(exc: Exception) -> bool:
    class_name = exc.__class__.__name__
    if class_name in {"ResourceExhausted", "TooManyRequests"}:
        return True
    code = getattr(exc, "code", None)
    if callable(code):
        try:
            code = code()
        except Exception:
            code = None
    return code == 429


def _call_with_backoff(
    fn: Callable[[], Any],
    *,
    operation: str = "gcp_api",
    max_attempts: int = 5,
    base_delay_seconds: float = 0.75,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Any:
    attempt = 0
    while True:
        attempt += 1
        try:
            return fn()
        except Exception as exc:
            if attempt >= max_attempts or not _is_retryable_gcp_error(exc):
                raise
            # GCP per-minute quotas (e.g., Cloud Logging 60 reads/min) need longer
            # backoff than brief 503 blips so the quota window can replenish.
            effective_base = max(base_delay_seconds, 2.0) if _is_rate_limit_error(exc) else base_delay_seconds
            delay = min(30.0, effective_base * (2 ** (attempt - 1))) + random.uniform(0.0, 0.5)
            logger.warning(
                "Transient GCP error (%s) during %s; retrying attempt %d/%d in %.2fs",
                exc.__class__.__name__,
                operation,
                attempt,
                max_attempts,
                delay,
            )
            sleep_fn(delay)


def sort_service_records(
    records: list[ServiceAccessRecord],
    sort_by: SortOrder,
) -> list[ServiceAccessRecord]:
    if sort_by == SortOrder.NAME:
        return sorted(
            records,
            key=lambda r: (r.platform.value, r.service_name.lower(), (r.location or "").lower()),
        )

    if sort_by == SortOrder.LAST_ACCESS_ASC:
        # Services with no recent access first (most stale), then oldest timestamp first.
        return sorted(
            records,
            key=lambda r: (
                0 if r.last_access_timestamp is None else 1,
                r.last_access_timestamp or datetime.min.replace(tzinfo=timezone.utc),
                r.service_name.lower(),
            ),
        )

    # Default: LAST_ACCESS_DESC — newest access first, services without access last.
    return sorted(
        records,
        key=lambda r: (
            0 if r.last_access_timestamp is not None else 1,
            -(r.last_access_timestamp.timestamp()) if r.last_access_timestamp is not None else 0.0,
            r.service_name.lower(),
        ),
    )


# Google-managed public Artifact Registry / GCR projects whose Container Analysis
# occurrences are not readable by external consumer projects (always HTTP 403).
EXTERNAL_GOOGLE_REGISTRY_PROJECTS: frozenset[str] = frozenset(
    {
        "ai-studio-registry-prod",
        "cloud-builders",
        "cloud-marketplace",
        "cloud-marketplace-containers",
        "cloud-ops-agents-artifacts",
        "cloudrun",
        "deeplearning-platform-release",
        "distroless",
        "gcr-cleaner",
        "gke-release",
        "google-containers",
        "google-samples",
        "kaniko-project",
        "serverless-runtimes",
        "vertex-ai",
    }
)


def _format_has_vulnerabilities_csv(value: bool | None, scan_status: str | None) -> str:
    if value is True:
        return "Yes"
    if value is False:
        return "No"
    if scan_status == "external_image":
        return "External Image"
    if scan_status == "unavailable":
        return "Unavailable"
    if scan_status == "unscanned":
        return "Unscanned"
    return ""


def render_report_csv(report: ServiceAccessReport) -> str:
    """Serialize a ServiceAccessReport into CSV format."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "project_id",
            "platform",
            "service_name",
            "location",
            "last_access_date",
            "last_access_timestamp",
            "days_since_last_access",
            "url",
            "deployed_by",
            "last_deployed_at",
            "has_vulnerabilities",
            "vulnerability_count",
            "vulnerable_versions",
            "vulnerability_scan_status",
            "latest_http_method",
            "latest_http_status",
            "latest_request_url",
            "revision_or_version",
            "log_fetch_error",
        ]
    )
    for item in report.services:
        latest = item.latest_log
        writer.writerow(
            [
                report.project_id,
                item.platform.value,
                item.service_name,
                item.location or "",
                item.last_access_date or "",
                item.last_access_timestamp.isoformat() if item.last_access_timestamp else "",
                "" if item.days_since_last_access is None else item.days_since_last_access,
                item.url or "",
                item.deployed_by or "",
                item.last_deployed_at.isoformat() if item.last_deployed_at else "",
                _format_has_vulnerabilities_csv(
                    item.has_vulnerabilities, item.vulnerability_scan_status
                ),
                "" if item.vulnerability_count is None else item.vulnerability_count,
                "; ".join(item.vulnerable_versions),
                item.vulnerability_scan_status or "",
                latest.http_method if latest and latest.http_method else "",
                "" if not latest or latest.http_status is None else latest.http_status,
                latest.request_url if latest and latest.request_url else "",
                latest.revision_or_version if latest and latest.revision_or_version else "",
                item.log_fetch_error or "",
            ]
        )
    return buffer.getvalue()


def normalize_container_image_uri(image_uri: str, default_project_id: str) -> tuple[str, str] | None:
    """Normalize a GCP container image URI to (resourceUrl, registry_project_id).

    Returns ``None`` if the image does not appear to be hosted in Artifact Registry
    (``*.pkg.dev``) or Container Registry (``*gcr.io``).
    """
    raw = (image_uri or "").strip()
    if not raw:
        return None
    stripped = re.sub(r"^https?://", "", raw)
    parts = [p for p in stripped.split("/") if p]
    if len(parts) < 3:
        return None
    host = parts[0].lower()
    if not (host.endswith(".pkg.dev") or host == "gcr.io" or host.endswith(".gcr.io")):
        return None
    registry_project = parts[1] if _PROJECT_ID_RE.match(parts[1]) else default_project_id
    return f"https://{stripped}", registry_project


def _format_grafeas_version(ver_obj: Any) -> str | None:
    if not isinstance(ver_obj, dict):
        return None
    full_name = ver_obj.get("fullName") or ver_obj.get("full_name")
    if full_name:
        return str(full_name)
    name = ver_obj.get("name")
    if not name:
        return None
    epoch = ver_obj.get("epoch")
    revision = ver_obj.get("revision")
    text = f"{epoch}:{name}" if epoch else str(name)
    if revision:
        text = f"{text}-{revision}"
    return text


def parse_container_analysis_occurrences(
    occurrences: Sequence[dict[str, Any]],
    service_version: str,
) -> list[VulnerabilityFinding]:
    """Parse Container Analysis / Grafeas v1 VULNERABILITY occurrences into VulnerabilityFinding objects."""
    findings: list[VulnerabilityFinding] = []
    seen: set[tuple[str, str, str | None, str | None]] = set()

    for occ in occurrences:
        if not isinstance(occ, dict):
            continue
        vuln = occ.get("vulnerability")
        if not isinstance(vuln, dict):
            continue

        note_name = str(occ.get("noteName") or occ.get("name") or "")
        cve_id = note_name.split("/")[-1] if note_name else "UNKNOWN"
        base_severity = str(
            vuln.get("effectiveSeverity") or vuln.get("severity") or "UNKNOWN"
        ).upper()
        if base_severity == "SEVERITY_UNSPECIFIED":
            base_severity = "UNKNOWN"

        cvss_raw = vuln.get("cvssScore")
        if cvss_raw is None and isinstance(vuln.get("cvssv3"), dict):
            cvss_raw = vuln["cvssv3"].get("baseScore")
        try:
            cvss_score = float(cvss_raw) if cvss_raw is not None else None
        except (TypeError, ValueError):
            cvss_score = None

        issues = vuln.get("packageIssue") or vuln.get("package_issue") or []
        if isinstance(issues, list) and issues:
            for issue in issues:
                if not isinstance(issue, dict):
                    continue
                affected_loc = issue.get("affectedLocation") or {}
                fixed_loc = issue.get("fixedLocation") or {}

                package = (
                    issue.get("affectedPackage")
                    or affected_loc.get("package")
                    or None
                )
                affected_ver = _format_grafeas_version(
                    issue.get("affectedVersion") or affected_loc.get("version")
                )
                fixed_ver = _format_grafeas_version(
                    issue.get("fixedVersion") or fixed_loc.get("version")
                )
                sev = str(
                    issue.get("effectiveSeverity")
                    or issue.get("severityName")
                    or base_severity
                ).upper()
                if sev not in _SEVERITY_RANK:
                    sev = base_severity if base_severity in _SEVERITY_RANK else "UNKNOWN"

                dedupe_key = (service_version, cve_id, str(package) if package else None, affected_ver)
                if dedupe_key in seen:
                    continue
                seen.add(dedupe_key)
                findings.append(
                    VulnerabilityFinding(
                        id=cve_id,
                        severity=sev,
                        service_version=service_version,
                        package=str(package) if package else None,
                        affected_version=affected_ver,
                        fixed_version=fixed_ver,
                        cvss_score=cvss_score,
                        source="artifact_analysis",
                    )
                )
        else:
            dedupe_key = (service_version, cve_id, None, None)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            findings.append(
                VulnerabilityFinding(
                    id=cve_id,
                    severity=base_severity if base_severity in _SEVERITY_RANK else "UNKNOWN",
                    service_version=service_version,
                    cvss_score=cvss_score,
                    source="artifact_analysis",
                )
            )

    return findings


def check_runtime_eos_vulnerability(
    runtime: str | None,
    service_version: str,
    as_of_date: date,
) -> VulnerabilityFinding | None:
    """Return a HIGH VulnerabilityFinding if an App Engine runtime is past End of Support."""
    if not runtime:
        return None
    normalized = runtime.strip().lower()
    eos_date = APP_ENGINE_RUNTIME_EOS_DATES.get(normalized)
    if eos_date is None or eos_date > as_of_date:
        return None
    return VulnerabilityFinding(
        id=f"EOS_RUNTIME:{normalized}",
        severity="HIGH",
        service_version=service_version,
        package=normalized,
        affected_version=f"{normalized} (EOS {eos_date.isoformat()})",
        fixed_version="Upgrade to a supported runtime",
        cvss_score=None,
        source="runtime_lifecycle",
    )


class GCPLogAccessAnalyzer:
    """Discovers Cloud Run & App Engine services and fetches their latest access logs."""

    def __init__(
        self,
        *,
        config: AppConfig | None = None,
        run_client: Any | None = None,
        run_revisions_client: Any | None = None,
        appengine_services_client: Any | None = None,
        appengine_apps_client: Any | None = None,
        appengine_versions_client: Any | None = None,
        logging_client: Any | None = None,
        vulnerability_fetcher: Callable[[str, str], list[dict[str, Any]]] | None = None,
        credentials: Any | None = None,
        max_concurrency: int | None = None,
        logging_min_interval_seconds: float = 1.1,
        logging_batch_size: int = 40,
        logging_page_size: int = 1000,
        now_fn: Callable[[], datetime] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._config = config if config is not None else load_config()
        self._run_client = run_client
        self._run_revisions_client = run_revisions_client
        self._uses_injected_run_client = run_client is not None
        self._appengine_services_client = appengine_services_client
        self._appengine_apps_client = appengine_apps_client
        self._appengine_versions_client = appengine_versions_client
        self._uses_injected_appengine_services_client = appengine_services_client is not None
        self._logging_client = logging_client
        self._vulnerability_fetcher = vulnerability_fetcher
        self._auth_session: Any | None = None
        self._credentials = credentials
        self._credentials_project_id: str | None = None
        self._credentials_loaded = credentials is not None
        self._logging_clients: dict[str, Any] = {}
        self._credentials_lock = threading.Lock()
        self._client_lock = threading.RLock()
        configured_concurrency = self._config.log_fetch_max_concurrency
        self.max_concurrency = max(1, min(max_concurrency or configured_concurrency, 20))
        self._logging_batch_size = max(1, min(logging_batch_size, 100))
        self._logging_page_size = max(1, min(logging_page_size, 1000))
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self._sleep_fn = sleep_fn
        self._logging_rate_limiter = _RateLimiter(
            min_interval_seconds=logging_min_interval_seconds,
            sleep_fn=self._sleep_fn,
        )

    def _get_credentials(self) -> tuple[Any | None, str | None]:
        if not self._credentials_loaded:
            with self._credentials_lock:
                if not self._credentials_loaded:
                    creds, cred_project = load_gcp_credentials(
                        self._config.google_application_credentials,
                        fallback_quota_project_id=self._config.project_id,
                    )
                    self._credentials = creds
                    self._credentials_project_id = cred_project
                    self._credentials_loaded = True
        return self._credentials, self._credentials_project_id

    def _get_run_client(self) -> Any:
        if self._run_client is None:
            credentials, _ = self._get_credentials()
            with self._client_lock:
                if self._run_client is None:
                    from google.cloud import run_v2

                    kwargs = {"credentials": credentials} if credentials is not None else {}
                    self._run_client = run_v2.ServicesClient(**kwargs)
        return self._run_client

    def _get_run_revisions_client(self) -> Any | None:
        if self._run_revisions_client is None:
            if self._uses_injected_run_client:
                return None
            credentials, _ = self._get_credentials()
            with self._client_lock:
                if self._run_revisions_client is None:
                    from google.cloud import run_v2

                    kwargs = {"credentials": credentials} if credentials is not None else {}
                    self._run_revisions_client = run_v2.RevisionsClient(**kwargs)
        return self._run_revisions_client

    def _get_authorized_session(self) -> Any:
        if self._auth_session is None:
            credentials, _ = self._get_credentials()
            with self._client_lock:
                if self._auth_session is None:
                    import google.auth
                    from google.auth.transport.requests import AuthorizedSession

                    creds = credentials
                    if creds is None:
                        creds, _ = google.auth.default(
                            scopes=["https://www.googleapis.com/auth/cloud-platform"]
                        )
                    self._auth_session = AuthorizedSession(creds)
        return self._auth_session

    def _get_appengine_services_client(self) -> Any:
        if self._appengine_services_client is None:
            credentials, _ = self._get_credentials()
            with self._client_lock:
                if self._appengine_services_client is None:
                    from google.cloud import appengine_admin_v1

                    kwargs = {"credentials": credentials} if credentials is not None else {}
                    self._appengine_services_client = appengine_admin_v1.ServicesClient(**kwargs)
        return self._appengine_services_client

    def _get_appengine_apps_client(self) -> Any:
        if self._appengine_apps_client is None:
            credentials, _ = self._get_credentials()
            with self._client_lock:
                if self._appengine_apps_client is None:
                    from google.cloud import appengine_admin_v1

                    kwargs = {"credentials": credentials} if credentials is not None else {}
                    self._appengine_apps_client = appengine_admin_v1.ApplicationsClient(**kwargs)
        return self._appengine_apps_client

    def _get_appengine_versions_client(self) -> Any | None:
        if self._appengine_versions_client is None:
            if self._uses_injected_appengine_services_client:
                return None
            credentials, _ = self._get_credentials()
            with self._client_lock:
                if self._appengine_versions_client is None:
                    from google.cloud import appengine_admin_v1

                    kwargs = {"credentials": credentials} if credentials is not None else {}
                    self._appengine_versions_client = appengine_admin_v1.VersionsClient(**kwargs)
        return self._appengine_versions_client

    def _get_logging_client(self, project_id: str) -> Any:
        if self._logging_client is not None:
            return self._logging_client
        credentials, _ = self._get_credentials()
        with self._client_lock:
            client = self._logging_clients.get(project_id)
            if client is None:
                from google.cloud import logging as cloud_logging

                kwargs: dict[str, Any] = {"project": project_id}
                if credentials is not None:
                    kwargs["credentials"] = credentials
                client = cloud_logging.Client(**kwargs)
                self._logging_clients[project_id] = client
            return client

    def _discover_cloud_run_regions_dynamic(self, project_id: str) -> list[str]:
        """Attempt to list Cloud Run locations dynamically; fall back to curated list."""
        try:
            import google.auth
            from google.auth.transport.requests import AuthorizedSession

            credentials, _ = self._get_credentials()
            if credentials is None:
                credentials, _ = google.auth.default(
                    scopes=["https://www.googleapis.com/auth/cloud-platform"]
                )
            session = AuthorizedSession(credentials)
            url = f"https://run.googleapis.com/v2/projects/{project_id}/locations"
            locations: list[str] = []
            page_token: str | None = None
            while True:
                params = {"pageSize": 100}
                if page_token:
                    params["pageToken"] = page_token
                resp = session.get(url, params=params, timeout=15)
                if resp.status_code != 200:
                    raise RuntimeError(f"HTTP {resp.status_code}: {resp.text[:200]}")
                payload = resp.json()
                for loc in payload.get("locations", []):
                    loc_id = loc.get("locationId")
                    if loc_id:
                        locations.append(loc_id)
                page_token = payload.get("nextPageToken")
                if not page_token:
                    break
            if locations:
                return sorted(set(locations))
        except Exception as exc:
            logger.info(
                "Falling back to built-in Cloud Run region list for project %s: %s",
                project_id,
                exc,
            )
        return list(DEFAULT_CLOUD_RUN_REGIONS)

    def _list_cloud_run_services_in_parent(
        self,
        client: Any,
        parent: str,
        fallback_region: str | None = None,
    ) -> tuple[list[DiscoveredService], list[str]]:
        pager = _call_with_backoff(
            lambda: client.list_services(request={"parent": parent}),
            operation=f"run.list_services({parent})",
            sleep_fn=self._sleep_fn,
        )
        services: list[DiscoveredService] = []
        for svc in pager:
            full_name = getattr(svc, "name", "")
            parsed_loc, service_name = parse_cloud_run_service_name(full_name)
            location = parsed_loc or fallback_region
            annotations = getattr(svc, "annotations", None)
            deployed_by = (
                getattr(svc, "last_modifier", None)
                or getattr(svc, "creator", None)
                or (annotations.get("serving.knative.dev/lastModifier") if hasattr(annotations, "get") else None)
                or (annotations.get("serving.knative.dev/creator") if hasattr(annotations, "get") else None)
                or None
            )
            version_targets = self._extract_cloud_run_version_targets(svc, service_name)
            services.append(
                DiscoveredService(
                    platform=Platform.CLOUD_RUN,
                    service_name=service_name,
                    location=location,
                    url=getattr(svc, "uri", None) or None,
                    resource_name=full_name or None,
                    last_deployed_at=to_utc_datetime(getattr(svc, "update_time", None)),
                    deployed_by=str(deployed_by).strip() if deployed_by else None,
                    version_targets=tuple(version_targets),
                )
            )
        unreachable = list(getattr(pager, "unreachable", []) or [])
        return services, unreachable

    def _extract_cloud_run_version_targets(
        self,
        svc: Any,
        service_name: str,
    ) -> list[VersionScanTarget]:
        """Collect active Cloud Run revision(s) and their container image URI(s) for vulnerability scanning."""
        # Gather active serving revision resource paths (traffic > 0), falling back to latest_ready_revision.
        rev_full_names: list[str] = []
        traffic_statuses = getattr(svc, "traffic_statuses", None) or []
        for ts in traffic_statuses:
            pct = getattr(ts, "percent", 0) or 0
            rev_path = getattr(ts, "revision", None)
            if pct > 0 and rev_path and str(rev_path) not in rev_full_names:
                rev_full_names.append(str(rev_path))

        latest_ready = getattr(svc, "latest_ready_revision", None)
        latest_created = getattr(svc, "latest_created_revision", None)
        if not rev_full_names and latest_ready:
            rev_full_names.append(str(latest_ready))
        if not rev_full_names and latest_created:
            rev_full_names.append(str(latest_created))

        # Collect template container image URIs directly from the Service object (0 extra RPCs).
        template = getattr(svc, "template", None)
        template_containers = getattr(template, "containers", None) or []
        template_images = [
            str(getattr(c, "image", "")).strip()
            for c in template_containers
            if getattr(c, "image", None)
        ]

        targets: list[VersionScanTarget] = []
        revisions_client = None
        needs_revision_lookup = (
            bool(rev_full_names)
            and (
                len(rev_full_names) > 1
                or not template_images
                or any("@sha256:" not in img for img in template_images)
            )
        )
        if needs_revision_lookup:
            try:
                revisions_client = self._get_run_revisions_client()
            except AuthenticationError:
                raise
            except Exception as exc:
                logger.debug("Could not initialize Cloud Run RevisionsClient: %s", exc)

        if rev_full_names and revisions_client is not None and hasattr(revisions_client, "get_revision"):
            for rev_path in rev_full_names[:5]:
                rev_short = rev_path.split("/")[-1]
                try:
                    rev = _call_with_backoff(
                        lambda rp=rev_path: revisions_client.get_revision(request={"name": rp}),
                        operation=f"run.get_revision({rev_path})",
                        sleep_fn=self._sleep_fn,
                    )
                    rev_containers = getattr(rev, "containers", None) or []
                    rev_images = [
                        str(getattr(c, "image", "")).strip()
                        for c in rev_containers
                        if getattr(c, "image", None)
                    ]
                    if rev_images:
                        for img in rev_images:
                            targets.append(VersionScanTarget(service_version=rev_short, image_uri=img))
                    else:
                        targets.append(VersionScanTarget(service_version=rev_short, image_uri=None))
                except Exception as exc:
                    logger.debug("Could not fetch Cloud Run revision '%s': %s", rev_path, exc)
                    if template_images:
                        for img in template_images:
                            targets.append(VersionScanTarget(service_version=rev_short, image_uri=img))
                    else:
                        targets.append(VersionScanTarget(service_version=rev_short, image_uri=None))
        else:
            rev_short = rev_full_names[0].split("/")[-1] if rev_full_names else service_name
            if template_images:
                for img in template_images:
                    targets.append(VersionScanTarget(service_version=rev_short, image_uri=img))
            elif rev_full_names:
                targets.append(VersionScanTarget(service_version=rev_short, image_uri=None))

        return targets

    def discover_cloud_run_services(
        self,
        project_id: str,
        regions: Sequence[str] | None = None,
        *,
        on_services_found: Callable[[list[DiscoveredService], str | None], None] | None = None,
        on_progress: Callable[[str], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> tuple[list[DiscoveredService], list[str]]:
        """Discover Cloud Run services in the given regions or across all regions."""
        warnings: list[str] = []
        try:
            client = self._get_run_client()
        except AuthenticationError:
            raise
        except Exception as exc:
            warnings.append(f"Cloud Run client initialization failed: {exc}")
            return [], warnings

        discovered: list[DiscoveredService] = []

        if regions:
            target_regions = list(regions)
        else:
            # Fast path: attempt wildcard parent `locations/-` first (1 RPC if supported).
            if on_progress:
                on_progress("Discovering Cloud Run services...")
            try:
                wildcard_services, unreachable = self._list_cloud_run_services_in_parent(
                    client, f"projects/{project_id}/locations/-"
                )
                unique_wildcard = self._deduplicate_services(wildcard_services)
                unique_wildcard, vuln_warnings = self._enrich_services_with_vulnerabilities(
                    project_id, unique_wildcard
                )
                warnings.extend(vuln_warnings)
                discovered.extend(unique_wildcard)
                if unique_wildcard and on_services_found:
                    on_services_found(unique_wildcard, None)
                if unreachable:
                    warnings.append(
                        f"Some Cloud Run locations were unreachable: {', '.join(unreachable)}"
                    )
                return unique_wildcard, warnings
            except Exception as exc:
                if not _is_wildcard_unsupported_error(exc):
                    warnings.append(
                        "Failed to list Cloud Run services "
                        f"(verify Cloud Run Admin API is enabled and roles/run.viewer is granted): {exc}"
                    )
                    return [], warnings
                logger.info(
                    "Cloud Run wildcard 'locations/-' unsupported; enumerating regions individually."
                )
                target_regions = self._discover_cloud_run_regions_dynamic(project_id)

        region_errors: list[str] = []
        seen_keys: set[tuple[Platform, str | None, str]] = set()
        completed_regions = 0
        total_regions = len(target_regions)
        workers = min(max(self.max_concurrency, 8), max(1, total_regions))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_to_region = {
                executor.submit(
                    self._list_cloud_run_services_in_parent,
                    client,
                    f"projects/{project_id}/locations/{region}",
                    region,
                ): region
                for region in target_regions
            }
            for future in as_completed(future_to_region):
                if cancel_event and cancel_event.is_set():
                    break
                region = future_to_region[future]
                completed_regions += 1
                try:
                    regional_services, _ = future.result()
                    fresh: list[DiscoveredService] = []
                    for svc in regional_services:
                        k = (svc.platform, svc.location, svc.service_name)
                        if k not in seen_keys:
                            seen_keys.add(k)
                            discovered.append(svc)
                            fresh.append(svc)
                    if fresh:
                        fresh, vuln_warnings = self._enrich_services_with_vulnerabilities(
                            project_id, fresh
                        )
                        for w in vuln_warnings:
                            if w not in warnings:
                                warnings.append(w)
                        discovered = [
                            s for s in discovered
                            if (s.platform, s.location, s.service_name)
                            not in {(f.platform, f.location, f.service_name) for f in fresh}
                        ]
                        discovered.extend(fresh)
                    if fresh and on_services_found:
                        on_services_found(fresh, region)
                except Exception as exc:
                    region_errors.append(f"{region}: {exc}")
                if on_progress and (completed_regions % 5 == 0 or completed_regions == total_regions):
                    on_progress(
                        f"Scanning Cloud Run regions ({completed_regions}/{total_regions})..."
                    )

        if region_errors:
            if len(region_errors) == len(target_regions):
                warnings.append(
                    "Failed to list Cloud Run services across all regions "
                    f"(sample error: {region_errors[0]}). Verify run.googleapis.com is enabled "
                    "and roles/run.viewer is granted."
                )
            else:
                warnings.append(
                    f"Skipped {len(region_errors)} Cloud Run region(s) due to errors "
                    f"(first: {region_errors[0]})."
                )

        return self._deduplicate_services(discovered), warnings

    def discover_app_engine_services(
        self,
        project_id: str,
    ) -> tuple[list[DiscoveredService], list[str]]:
        """Discover all App Engine services for the GCP project."""
        warnings: list[str] = []
        try:
            services_client = self._get_appengine_services_client()
        except AuthenticationError:
            raise
        except Exception as exc:
            warnings.append(f"App Engine client initialization failed: {exc}")
            return [], warnings

        app_location: str | None = None
        default_hostname: str | None = None
        try:
            apps_client = self._get_appengine_apps_client()
            app_info = _call_with_backoff(
                lambda: apps_client.get_application(request={"name": f"apps/{project_id}"}),
                operation=f"appengine.get_application(apps/{project_id})",
                sleep_fn=self._sleep_fn,
            )
            app_location = getattr(app_info, "location_id", None) or None
            default_hostname = getattr(app_info, "default_hostname", None) or None
        except Exception as exc:
            # If the App Engine application doesn't exist, list_services below will also report it.
            logger.debug("Could not fetch App Engine application metadata: %s", exc)

        discovered: list[DiscoveredService] = []
        raw_services: list[tuple[str, str | None, str, dict[str, float]]] = []
        try:
            pager = _call_with_backoff(
                lambda: services_client.list_services(request={"parent": f"apps/{project_id}"}),
                operation=f"appengine.list_services(apps/{project_id})",
                sleep_fn=self._sleep_fn,
            )
            for svc in pager:
                service_id = getattr(svc, "id", None)
                if not service_id:
                    full_name = getattr(svc, "name", "")
                    service_id = full_name.split("/")[-1] if full_name else "unknown"

                url: str | None = None
                if default_hostname:
                    if service_id == "default":
                        url = f"https://{default_hostname}"
                    else:
                        url = f"https://{service_id}-dot-{default_hostname}"

                split = getattr(svc, "split", None)
                raw_allocs = getattr(split, "allocations", None) or {}
                allocations: dict[str, float] = {}
                if hasattr(raw_allocs, "items"):
                    for ver_id, weight in raw_allocs.items():
                        try:
                            allocations[str(ver_id)] = float(weight)
                        except (TypeError, ValueError):
                            continue

                resource_name = getattr(svc, "name", None) or f"apps/{project_id}/services/{service_id}"
                raw_services.append((service_id, url, resource_name, allocations))
        except Exception as exc:
            warnings.append(
                f"Could not list App Engine services for project '{project_id}' "
                f"(App Engine may not be enabled or roles/appengine.appViewer is missing): {exc}"
            )
            return [], warnings

        version_meta_map: dict[
            str, tuple[str | None, datetime | None, list[VersionScanTarget]]
        ] = {}
        if raw_services:
            try:
                versions_client = self._get_appengine_versions_client()
            except AuthenticationError:
                raise
            except Exception as exc:
                logger.debug("Could not initialize App Engine VersionsClient: %s", exc)
                versions_client = None

            if versions_client is not None:
                workers = min(self.max_concurrency, len(raw_services))
                with ThreadPoolExecutor(max_workers=workers) as executor:
                    future_to_sid = {
                        executor.submit(
                            self._fetch_app_engine_version_metadata,
                            versions_client,
                            project_id,
                            service_id,
                            allocations,
                        ): service_id
                        for service_id, _, _, allocations in raw_services
                    }
                    for future in as_completed(future_to_sid):
                        sid = future_to_sid[future]
                        try:
                            version_meta_map[sid] = future.result()
                        except Exception as exc:
                            logger.debug(
                                "Could not fetch App Engine version metadata for '%s': %s",
                                sid,
                                exc,
                            )

        for service_id, url, resource_name, _ in raw_services:
            deployed_by, last_deployed_at, version_targets = version_meta_map.get(
                service_id, (None, None, [])
            )
            discovered.append(
                DiscoveredService(
                    platform=Platform.APP_ENGINE,
                    service_name=service_id,
                    location=app_location,
                    url=url,
                    resource_name=resource_name,
                    last_deployed_at=last_deployed_at,
                    deployed_by=deployed_by,
                    version_targets=tuple(version_targets),
                )
            )

        deduped = self._deduplicate_services(discovered)
        enriched, vuln_warnings = self._enrich_services_with_vulnerabilities(project_id, deduped)
        warnings.extend(vuln_warnings)
        return enriched, warnings

    @staticmethod
    def _extract_app_engine_version_target(ver: Any, fallback_id: str) -> VersionScanTarget:
        ver_id = str(getattr(ver, "id", None) or fallback_id)
        raw_runtime = getattr(ver, "runtime", None)
        runtime = str(raw_runtime).strip() if raw_runtime else None
        deployment = getattr(ver, "deployment", None)
        container = getattr(deployment, "container", None)
        raw_image = getattr(container, "image", None)
        image_uri = str(raw_image).strip() if raw_image else None
        label = f"{ver_id} ({runtime})" if runtime else ver_id
        return VersionScanTarget(service_version=label, image_uri=image_uri, runtime=runtime)

    def _fetch_app_engine_version_metadata(
        self,
        versions_client: Any,
        project_id: str,
        service_id: str,
        allocations: dict[str, float],
    ) -> tuple[str | None, datetime | None, list[VersionScanTarget]]:
        """Extract (deployed_by, last_deployed_at, version_targets) from App Engine versions."""
        # Fast path: inspect active traffic-serving version(s) via get_version (FULL view gives container image).
        active_versions = [
            ver_id
            for ver_id, weight in sorted(
                allocations.items(),
                key=lambda kv: kv[1],
                reverse=True,
            )
            if weight > 0
        ]
        best_version: Any | None = None
        targets: list[VersionScanTarget] = []

        if active_versions and hasattr(versions_client, "get_version"):
            candidates: list[tuple[float, datetime, Any]] = []
            for ver_id in active_versions[:5]:
                ver_name = f"apps/{project_id}/services/{service_id}/versions/{ver_id}"
                try:
                    ver = _call_with_backoff(
                        lambda vn=ver_name: versions_client.get_version(
                            request={"name": vn, "view": 1}
                        ),
                        operation=f"appengine.get_version({ver_name})",
                        sleep_fn=self._sleep_fn,
                    )
                    created_at = to_utc_datetime(getattr(ver, "create_time", None)) or datetime.min.replace(
                        tzinfo=timezone.utc
                    )
                    candidates.append((allocations.get(ver_id, 0.0), created_at, ver))
                    targets.append(self._extract_app_engine_version_target(ver, ver_id))
                except Exception as exc:
                    logger.debug("Could not fetch App Engine version '%s': %s", ver_name, exc)
            if candidates:
                candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
                best_version = candidates[0][2]

        # Fallback: list versions and select the most recently created version.
        if best_version is None and hasattr(versions_client, "list_versions"):
            parent = f"apps/{project_id}/services/{service_id}"
            pager = _call_with_backoff(
                lambda: versions_client.list_versions(request={"parent": parent, "view": 0}),
                operation=f"appengine.list_versions({parent})",
                sleep_fn=self._sleep_fn,
            )
            best_time = datetime.min.replace(tzinfo=timezone.utc)
            for ver in pager:
                ver_time = to_utc_datetime(getattr(ver, "create_time", None))
                if best_version is None:
                    best_version = ver
                    if ver_time is not None:
                        best_time = ver_time
                elif ver_time is not None and ver_time > best_time:
                    best_version = ver
                    best_time = ver_time
            if best_version is not None:
                targets.append(
                    self._extract_app_engine_version_target(
                        best_version, str(getattr(best_version, "id", "latest"))
                    )
                )

        if best_version is None:
            return None, None, targets

        raw_creator = getattr(best_version, "created_by", None)
        deployed_by = str(raw_creator).strip() if raw_creator else None
        last_deployed_at = to_utc_datetime(getattr(best_version, "create_time", None))
        return deployed_by, last_deployed_at, targets

    def _query_container_analysis_occurrences(
        self,
        registry_project: str,
        resource_url: str,
    ) -> tuple[list[dict[str, Any]] | None, str | None]:
        """Fetch Container Analysis VULNERABILITY occurrences for a single container image URI.

        Returns ``(occurrences, unavailable_reason)``. ``occurrences`` is ``None`` when
        Container Analysis is unavailable/forbidden for ``registry_project``.
        """
        if self._vulnerability_fetcher is not None:
            return self._vulnerability_fetcher(registry_project, resource_url), None

        # Keep offline unit tests deterministic when fake GCP clients are injected without credentials.
        if (
            (self._uses_injected_run_client or self._uses_injected_appengine_services_client)
            and self._credentials is None
        ):
            return None, "skipped_offline_mock"

        session = self._get_authorized_session()
        url = f"https://containeranalysis.googleapis.com/v1/projects/{registry_project}/occurrences"
        escaped_url = escape_filter_value(resource_url)
        filter_expr = f'kind="VULNERABILITY" AND resourceUrl="{escaped_url}"'

        all_occurrences: list[dict[str, Any]] = []
        page_token: str | None = None
        for _ in range(3):
            params: dict[str, Any] = {"filter": filter_expr, "pageSize": 1000}
            if page_token:
                params["pageToken"] = page_token
            resp = session.get(url, params=params, timeout=15)
            if resp.status_code in {403, 404}:
                return (
                    None,
                    f"Container Analysis API unavailable for project '{registry_project}' "
                    "(enable containeranalysis.googleapis.com and grant "
                    "roles/containeranalysis.occurrences.viewer).",
                )
            if resp.status_code != 200:
                raise RuntimeError(f"HTTP {resp.status_code}: {resp.text[:200]}")
            payload = resp.json()
            all_occurrences.extend(payload.get("occurrences") or [])
            page_token = payload.get("nextPageToken")
            if not page_token:
                break

        return all_occurrences, None

    def _enrich_services_with_vulnerabilities(
        self,
        project_id: str,
        services: list[DiscoveredService],
    ) -> tuple[list[DiscoveredService], list[str]]:
        """Attach vulnerability findings, counts, and affected versions to discovered services."""
        if not services:
            return services, []

        warnings: list[str] = []
        now_utc = to_utc_datetime(self._now_fn())
        assert now_utc is not None
        today = now_utc.date()

        # Collect unique GCP container image URIs across all services to deduplicate API calls.
        unique_images: dict[str, tuple[str, str]] = {}
        for svc in services:
            for target in svc.version_targets:
                if target.image_uri:
                    normalized = normalize_container_image_uri(target.image_uri, project_id)
                    if normalized is not None:
                        unique_images[target.image_uri] = normalized

        # Query Container Analysis concurrently, short-circuiting any project returning 403/404.
        occurrences_by_image: dict[str, list[dict[str, Any]]] = {}
        unavailable_projects: dict[str, str] = {}
        external_unavailable_projects: set[str] = set()
        image_errors: dict[str, str] = {}
        short_circuit_lock = threading.Lock()

        # Skip wasted 403 round-trips for known Google-managed public image projects
        # (unless a custom vulnerability_fetcher is injected in unit tests).
        if self._vulnerability_fetcher is None:
            for _, (_, reg_proj) in unique_images.items():
                if reg_proj != project_id and reg_proj in EXTERNAL_GOOGLE_REGISTRY_PROJECTS:
                    external_unavailable_projects.add(reg_proj)

        def _fetch_one_image(raw_uri: str, resource_url: str, registry_project: str) -> None:
            with short_circuit_lock:
                if (
                    registry_project in unavailable_projects
                    or registry_project in external_unavailable_projects
                ):
                    return
            try:
                occs, unavail_msg = self._query_container_analysis_occurrences(
                    registry_project, resource_url
                )
                if unavail_msg is not None:
                    with short_circuit_lock:
                        if registry_project != project_id and unavail_msg != "skipped_offline_mock":
                            external_unavailable_projects.add(registry_project)
                            logger.info(
                                "Skipping Container Analysis for external registry project '%s' (not accessible from '%s').",
                                registry_project,
                                project_id,
                            )
                        else:
                            unavailable_projects.setdefault(registry_project, unavail_msg)
                    return
                with short_circuit_lock:
                    occurrences_by_image[raw_uri] = occs or []
            except Exception as exc:
                logger.debug("Container Analysis lookup failed for '%s': %s", resource_url, exc)
                with short_circuit_lock:
                    image_errors[raw_uri] = str(exc)

        if unique_images:
            # Probe one image per distinct registry project first to avoid 40x 403 storms if disabled.
            probed_images: set[str] = set()
            by_reg_proj: dict[str, list[tuple[str, str]]] = {}
            for raw_uri, (res_url, reg_proj) in unique_images.items():
                if reg_proj in external_unavailable_projects:
                    continue
                by_reg_proj.setdefault(reg_proj, []).append((raw_uri, res_url))

            for reg_proj, items in by_reg_proj.items():
                first_raw, first_res = items[0]
                _fetch_one_image(first_raw, first_res, reg_proj)
                probed_images.add(first_raw)

            remaining_images = [
                (raw_uri, res_url, reg_proj)
                for raw_uri, (res_url, reg_proj) in unique_images.items()
                if raw_uri not in probed_images
                and reg_proj not in unavailable_projects
                and reg_proj not in external_unavailable_projects
            ]
            if remaining_images:
                workers = min(max(self.max_concurrency, 6), len(remaining_images))
                with ThreadPoolExecutor(max_workers=workers) as executor:
                    futs = [
                        executor.submit(_fetch_one_image, raw_uri, res_url, reg_proj)
                        for raw_uri, res_url, reg_proj in remaining_images
                    ]
                    for fut in as_completed(futs):
                        fut.result()

        # Only surface actionable Container Analysis warnings for the target project itself.
        for reg_proj, msg in unavailable_projects.items():
            if reg_proj == project_id and msg != "skipped_offline_mock" and msg not in warnings:
                warnings.append(msg)

        enriched: list[DiscoveredService] = []
        for svc in services:
            findings: list[VulnerabilityFinding] = []
            had_successful_check = False
            had_unavailable_check = False
            had_external_image_check = False
            had_error_check = False

            for target in svc.version_targets:
                # 1. App Engine runtime End-of-Support security check
                if target.runtime:
                    had_successful_check = True
                    eos_finding = check_runtime_eos_vulnerability(
                        target.runtime, target.service_version, today
                    )
                    if eos_finding is not None:
                        findings.append(eos_finding)

                # 2. Container Analysis CVE scan (Cloud Run & containerized App Engine)
                if target.image_uri:
                    normalized = normalize_container_image_uri(target.image_uri, project_id)
                    if normalized is None:
                        continue
                    _, reg_proj = normalized
                    if reg_proj in external_unavailable_projects:
                        had_external_image_check = True
                    elif reg_proj in unavailable_projects:
                        had_unavailable_check = True
                    elif target.image_uri in image_errors:
                        had_error_check = True
                    elif target.image_uri in occurrences_by_image:
                        had_successful_check = True
                        findings.extend(
                            parse_container_analysis_occurrences(
                                occurrences_by_image[target.image_uri],
                                target.service_version,
                            )
                        )

            # Deduplicate across container images & sort highest severity first
            deduped_findings: list[VulnerabilityFinding] = []
            seen_findings: set[tuple[str, str, str | None, str | None]] = set()
            for f in findings:
                fkey = (f.service_version, f.id, f.package, f.affected_version)
                if fkey not in seen_findings:
                    seen_findings.add(fkey)
                    deduped_findings.append(f)

            deduped_findings.sort(
                key=lambda f: (
                    _SEVERITY_RANK.get(f.severity, 99),
                    -(f.cvss_score or 0.0),
                    f.id,
                    f.service_version,
                )
            )

            severity_counts: dict[str, int] = {}
            vuln_versions: list[str] = []
            for f in deduped_findings:
                severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
                if f.service_version and f.service_version not in vuln_versions:
                    vuln_versions.append(f.service_version)

            if deduped_findings:
                has_vulns: bool | None = True
                vuln_count: int | None = len(deduped_findings)
                scan_status = "scanned"
            elif had_successful_check:
                has_vulns = False
                vuln_count = 0
                scan_status = "scanned"
            elif had_unavailable_check:
                has_vulns = None
                vuln_count = None
                scan_status = "unavailable"
            elif had_external_image_check:
                has_vulns = None
                vuln_count = None
                scan_status = "external_image"
            elif had_error_check:
                has_vulns = None
                vuln_count = None
                scan_status = "error"
            else:
                has_vulns = None
                vuln_count = None
                scan_status = "unscanned"

            enriched.append(
                replace(
                    svc,
                    has_vulnerabilities=has_vulns,
                    vulnerability_count=vuln_count,
                    vulnerable_versions=tuple(vuln_versions),
                    vulnerability_severity_counts=severity_counts,
                    vulnerability_scan_status=scan_status,
                    vulnerabilities=tuple(deduped_findings[:_MAX_STORED_VULN_FINDINGS]),
                )
            )

        return enriched, warnings

    def _fetch_logging_page(
        self,
        logging_client: Any,
        project_id: str,
        log_filter: str,
        *,
        page_size: int,
        page_token: str | None = None,
    ) -> tuple[list[Any], str | None]:
        """Fetch strictly one page of Cloud Logging entries with rate limiting and backoff."""
        self._logging_rate_limiter.wait()

        logging_api = getattr(logging_client, "logging_api", None)
        gapic_api = getattr(logging_api, "_gapic_api", None)
        if gapic_api is not None and hasattr(gapic_api, "list_log_entries"):
            from google.cloud.logging_v2._gapic import _parse_log_entry
            from google.cloud.logging_v2._helpers import entry_from_resource
            from google.cloud.logging_v2.types import ListLogEntriesRequest, LogEntry as LogEntryPB

            request = ListLogEntriesRequest(
                resource_names=[f"projects/{project_id}"],
                filter=log_filter,
                order_by="timestamp desc",
                page_size=page_size,
                page_token=page_token or "",
            )

            def _single_gapic_page() -> Any:
                # list_log_entries returns a ListLogEntriesPager initialized with the
                # first page's response; reading .entries and .next_page_token performs
                # strictly ONE RPC (preventing hidden multi-page scans).
                return gapic_api.list_log_entries(request=request, timeout=30.0)

            pager = _call_with_backoff(
                _single_gapic_page,
                operation="logging.list_log_entries",
                sleep_fn=self._sleep_fn,
            )
            loggers: dict[str, Any] = {}
            entries = [
                entry_from_resource(_parse_log_entry(LogEntryPB.pb(raw)), logging_client, loggers=loggers)
                for raw in pager.entries
            ]
            next_token = getattr(pager, "next_page_token", None) or None
            return entries, next_token

        # Fallback for HTTP transport or test mocks implementing list_entries(...)
        def _fallback_query() -> list[Any]:
            kwargs: dict[str, Any] = {
                "filter_": log_filter,
                "order_by": "timestamp desc",
                "page_size": page_size,
                "max_results": page_size,
            }
            if page_token:
                kwargs["page_token"] = page_token
            return list(logging_client.list_entries(**kwargs))

        entries = _call_with_backoff(
            _fallback_query,
            operation="logging.list_entries",
            sleep_fn=self._sleep_fn,
        )
        # When using the generic generator API, we don't receive an explicit page token;
        # assume more entries may exist only if the page was completely filled.
        next_token = "__more__" if len(entries) >= page_size else None
        return entries, next_token

    @staticmethod
    def _build_access_record(
        service: DiscoveredService,
        summary: LatestLogSummary | None,
        now_utc: datetime,
        error: str | None = None,
    ) -> ServiceAccessRecord:
        if summary is not None:
            days_since = max(0, (now_utc - summary.timestamp).days)
            return ServiceAccessRecord(
                platform=service.platform,
                service_name=service.service_name,
                location=service.location,
                url=service.url,
                last_access_date=summary.timestamp.date().isoformat(),
                last_access_timestamp=summary.timestamp,
                days_since_last_access=days_since,
                last_deployed_at=service.last_deployed_at,
                deployed_by=service.deployed_by,
                has_vulnerabilities=service.has_vulnerabilities,
                vulnerability_count=service.vulnerability_count,
                vulnerable_versions=service.vulnerable_versions,
                vulnerability_severity_counts=dict(service.vulnerability_severity_counts),
                vulnerability_scan_status=service.vulnerability_scan_status,
                vulnerabilities=service.vulnerabilities,
                latest_log=summary,
                log_fetch_error=None,
            )
        return ServiceAccessRecord(
            platform=service.platform,
            service_name=service.service_name,
            location=service.location,
            url=service.url,
            last_access_date=None,
            last_access_timestamp=None,
            days_since_last_access=None,
            last_deployed_at=service.last_deployed_at,
            deployed_by=service.deployed_by,
            has_vulnerabilities=service.has_vulnerabilities,
            vulnerability_count=service.vulnerability_count,
            vulnerable_versions=service.vulnerable_versions,
            vulnerability_severity_counts=dict(service.vulnerability_severity_counts),
            vulnerability_scan_status=service.vulnerability_scan_status,
            vulnerabilities=service.vulnerabilities,
            latest_log=None,
            log_fetch_error=error,
        )

    def _fetch_latest_logs_for_platform(
        self,
        logging_client: Any,
        project_id: str,
        platform: Platform,
        services: Sequence[DiscoveredService],
        window_start: datetime,
        now_utc: datetime,
        log_scope: LogScope,
        *,
        on_records_resolved: Callable[[list[ServiceAccessRecord]], None] | None = None,
        on_progress: Callable[[str], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> tuple[list[ServiceAccessRecord], list[str]]:
        """Resolve latest access logs for all services on a platform via batched exclusion sweeps.

        Instead of issuing 1+ Cloud Logging RPCs per service (which rapidly trips
        Cloud Logging's 60 read-requests/minute quota on projects with many services
        or idle services), each sweep queries all unresolved services in a single
        batched filter (`page_size=1000`). Once active services are found on a page,
        they are emitted immediately (for incremental UI streaming) and excluded
        from the next sweep round so noisy services don't mask quieter ones and
        idle services share a single scan of the lookback window.
        """
        records: list[ServiceAccessRecord] = []
        warnings: list[str] = []
        max_empty_pages_per_round = 15
        platform_label = "Cloud Run" if platform == Platform.CLOUD_RUN else "App Engine"

        for start in range(0, len(services), self._logging_batch_size):
            if cancel_event and cancel_event.is_set():
                break
            batch = list(services[start : start + self._logging_batch_size])
            unresolved: dict[tuple[Platform, str, str], DiscoveredService] = {
                _service_lookup_key(svc.platform, svc.service_name, svc.location): svc
                for svc in batch
            }
            resolved: dict[tuple[Platform, str, str], LatestLogSummary] = {}
            errors: dict[tuple[Platform, str, str], str] = {}
            emitted_keys: set[tuple[Platform, str, str]] = set()
            round_num = 0

            try:
                while unresolved and not (cancel_event and cancel_event.is_set()):
                    round_num += 1
                    if on_progress:
                        on_progress(
                            f"Querying {platform_label} logs (sweep {round_num}, "
                            f"{len(unresolved)} remaining)..."
                        )
                    log_filter = build_batch_log_filter(
                        project_id=project_id,
                        platform=platform,
                        services=list(unresolved.values()),
                        window_start=window_start,
                        log_scope=log_scope,
                    )
                    page_token: str | None = None
                    empty_pages = 0
                    exhausted_batch = False

                    while unresolved and not (cancel_event and cancel_event.is_set()):
                        entries, next_page_token = self._fetch_logging_page(
                            logging_client,
                            project_id,
                            log_filter,
                            page_size=self._logging_page_size,
                            page_token=page_token,
                        )
                        newly_resolved_records: list[ServiceAccessRecord] = []
                        for entry in entries:
                            entry_key = _extract_entry_service_key(entry, platform)
                            if entry_key is None:
                                continue
                            matched_key = entry_key
                            if matched_key not in unresolved and platform == Platform.CLOUD_RUN:
                                fallback_key = _service_lookup_key(Platform.CLOUD_RUN, entry_key[2], None)
                                if fallback_key in unresolved:
                                    matched_key = fallback_key
                            if matched_key not in unresolved:
                                continue

                            summary = extract_latest_log_summary(entry, platform)
                            if summary is not None:
                                svc_obj = unresolved.pop(matched_key)
                                resolved[matched_key] = summary
                                emitted_keys.add(matched_key)
                                newly_resolved_records.append(
                                    self._build_access_record(svc_obj, summary, now_utc)
                                )

                        if newly_resolved_records and on_records_resolved:
                            on_records_resolved(newly_resolved_records)

                        if not unresolved:
                            break

                        if not next_page_token:
                            exhausted_batch = True
                            break

                        if newly_resolved_records:
                            # Re-issue a tighter filter excluding all newly resolved (potentially
                            # high-volume) services so quieter services surface immediately.
                            break

                        empty_pages += 1
                        if empty_pages >= max_empty_pages_per_round or next_page_token == "__more__":
                            warnings.append(
                                f"Stopped scanning {platform.value} logs after {empty_pages} "
                                f"non-matching page(s); {len(unresolved)} service(s) may still have "
                                "older logs inside the lookback window."
                            )
                            exhausted_batch = True
                            break
                        if on_progress:
                            on_progress(
                                f"Scanning older {platform_label} logs "
                                f"(page {empty_pages + 1}, {len(unresolved)} remaining)..."
                            )
                        page_token = next_page_token

                    if exhausted_batch:
                        break
            except Exception as exc:
                logger.warning(
                    "Failed during batched %s log fetch (%d unresolved service(s)): %s",
                    platform.value,
                    len(unresolved),
                    exc,
                )
                for key in unresolved:
                    errors[key] = str(exc)

            final_unemitted: list[ServiceAccessRecord] = []
            for svc in batch:
                key = _service_lookup_key(svc.platform, svc.service_name, svc.location)
                rec = self._build_access_record(
                    svc,
                    resolved.get(key),
                    now_utc,
                    error=errors.get(key),
                )
                records.append(rec)
                if key not in emitted_keys:
                    final_unemitted.append(rec)

            if final_unemitted and on_records_resolved and not (cancel_event and cancel_event.is_set()):
                on_records_resolved(final_unemitted)

        return records, warnings

    @staticmethod
    def _deduplicate_services(services: Iterable[DiscoveredService]) -> list[DiscoveredService]:
        seen: set[tuple[Platform, str | None, str]] = set()
        unique: list[DiscoveredService] = []
        for svc in services:
            key = (svc.platform, svc.location, svc.service_name)
            if key not in seen:
                seen.add(key)
                unique.append(svc)
        return unique

    @staticmethod
    def _serialize_vulnerability_finding(f: VulnerabilityFinding) -> dict[str, Any]:
        return {
            "id": f.id,
            "severity": f.severity,
            "service_version": f.service_version,
            "package": f.package,
            "affected_version": f.affected_version,
            "fixed_version": f.fixed_version,
            "cvss_score": f.cvss_score,
            "source": f.source,
        }

    @staticmethod
    def _serialize_discovered_service(svc: DiscoveredService) -> dict[str, Any]:
        return {
            "platform": svc.platform.value,
            "service_name": svc.service_name,
            "location": svc.location,
            "url": svc.url,
            "last_access_date": None,
            "last_access_timestamp": None,
            "days_since_last_access": None,
            "last_deployed_at": svc.last_deployed_at.isoformat() if svc.last_deployed_at else None,
            "deployed_by": svc.deployed_by,
            "has_vulnerabilities": svc.has_vulnerabilities,
            "vulnerability_count": svc.vulnerability_count,
            "vulnerable_versions": list(svc.vulnerable_versions),
            "vulnerability_severity_counts": dict(svc.vulnerability_severity_counts),
            "vulnerability_scan_status": svc.vulnerability_scan_status,
            "vulnerabilities": [
                GCPLogAccessAnalyzer._serialize_vulnerability_finding(f)
                for f in svc.vulnerabilities
            ],
            "latest_log": None,
            "log_fetch_error": None,
            "status": "pending",
        }

    @staticmethod
    def _serialize_access_record(
        rec: ServiceAccessRecord,
        *,
        include_latest_log: bool = True,
    ) -> dict[str, Any]:
        latest_dict = None
        if include_latest_log and rec.latest_log is not None:
            latest_dict = {
                "timestamp": rec.latest_log.timestamp.isoformat(),
                "log_name": rec.latest_log.log_name,
                "severity": rec.latest_log.severity,
                "http_method": rec.latest_log.http_method,
                "http_status": rec.latest_log.http_status,
                "request_url": rec.latest_log.request_url,
                "revision_or_version": rec.latest_log.revision_or_version,
            }
        return {
            "platform": rec.platform.value,
            "service_name": rec.service_name,
            "location": rec.location,
            "url": rec.url,
            "last_access_date": rec.last_access_date,
            "last_access_timestamp": (
                rec.last_access_timestamp.isoformat() if rec.last_access_timestamp else None
            ),
            "days_since_last_access": rec.days_since_last_access,
            "last_deployed_at": rec.last_deployed_at.isoformat() if rec.last_deployed_at else None,
            "deployed_by": rec.deployed_by,
            "has_vulnerabilities": rec.has_vulnerabilities,
            "vulnerability_count": rec.vulnerability_count,
            "vulnerable_versions": list(rec.vulnerable_versions),
            "vulnerability_severity_counts": dict(rec.vulnerability_severity_counts),
            "vulnerability_scan_status": rec.vulnerability_scan_status,
            "vulnerabilities": [
                GCPLogAccessAnalyzer._serialize_vulnerability_finding(f)
                for f in rec.vulnerabilities
            ],
            "latest_log": latest_dict,
            "log_fetch_error": rec.log_fetch_error,
            "status": "checked",
        }

    def stream_services_last_access(
        self,
        *,
        project_id: str | None = None,
        platforms: Sequence[Platform] | None = None,
        regions: Sequence[str] | str | None = None,
        lookback_days: int = 30,
        log_scope: LogScope = LogScope.REQUESTS,
        sort_by: SortOrder = SortOrder.LAST_ACCESS_DESC,
        include_latest_log: bool = True,
        emit: Callable[[str, dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> ServiceAccessReport:
        """Discover services and stream log-access results incrementally as they arrive."""
        if lookback_days < 1 or lookback_days > 3650:
            raise ConfigurationError("lookback_days must be between 1 and 3650.")

        cred_project_id: str | None = None
        needs_real_client = (
            self._run_client is None
            or self._appengine_services_client is None
            or self._logging_client is None
        )
        if self._config.google_application_credentials and needs_real_client and not self._credentials_loaded:
            _, cred_project_id = self._get_credentials()
        else:
            cred_project_id = self._credentials_project_id

        resolved_project = resolve_project_id(
            project_id,
            config=self._config,
            credentials_project_id=cred_project_id,
        )
        target_platforms = list(dict.fromkeys(platforms or [Platform.CLOUD_RUN, Platform.APP_ENGINE]))

        parsed_regions = parse_regions_input(regions)
        if parsed_regions is None and self._config.cloud_run_regions:
            parsed_regions = parse_regions_input(self._config.cloud_run_regions)

        now_utc = to_utc_datetime(self._now_fn())
        assert now_utc is not None
        window_start = now_utc - timedelta(days=lookback_days)

        emit_lock = threading.Lock()
        counters = {"total": 0, "checked": 0}

        def safe_emit(event_name: str, payload: dict[str, Any]) -> None:
            if emit is None or (cancel_event and cancel_event.is_set()):
                return
            with emit_lock:
                emit(event_name, payload)

        safe_emit(
            "started",
            {
                "project_id": resolved_project,
                "generated_at": now_utc.isoformat(),
                "lookback_days": lookback_days,
                "window_start": window_start.isoformat(),
                "log_scope": log_scope.value,
                "platforms_queried": [p.value for p in target_platforms],
            },
        )

        # Initialize Cloud Logging client lazily on first discovered service (shared safely across threads).
        logging_client_box: dict[str, Any] = {"client": None}
        logging_init_lock = threading.Lock()

        def ensure_logging_client() -> Any:
            with logging_init_lock:
                if logging_client_box["client"] is None:
                    try:
                        logging_client_box["client"] = self._get_logging_client(resolved_project)
                    except Exception as exc:
                        raise AuthenticationError(
                            f"Failed to initialize Cloud Logging client for project '{resolved_project}': {exc}"
                        ) from exc
                return logging_client_box["client"]

        def run_platform_pipeline(
            platform: Platform,
        ) -> tuple[list[ServiceAccessRecord], list[str]]:
            platform_warnings: list[str] = []

            def on_found(new_services: list[DiscoveredService], region_label: str | None) -> None:
                if not new_services:
                    return
                with emit_lock:
                    counters["total"] += len(new_services)
                    total_now = counters["total"]
                    checked_now = counters["checked"]
                safe_emit(
                    "services_discovered",
                    {
                        "platform": platform.value,
                        "region": region_label,
                        "services": [self._serialize_discovered_service(s) for s in new_services],
                        "total_count": total_now,
                        "checked_count": checked_now,
                    },
                )

            def on_progress(message: str) -> None:
                with emit_lock:
                    total_now = counters["total"]
                    checked_now = counters["checked"]
                safe_emit(
                    "progress",
                    {
                        "platform": platform.value,
                        "message": message,
                        "total_count": total_now,
                        "checked_count": checked_now,
                    },
                )

            if platform == Platform.CLOUD_RUN:
                discovered_svcs, disc_warnings = self.discover_cloud_run_services(
                    resolved_project,
                    regions=parsed_regions,
                    on_services_found=on_found,
                    on_progress=on_progress,
                    cancel_event=cancel_event,
                )
            else:
                on_progress("Discovering App Engine services...")
                discovered_svcs, disc_warnings = self.discover_app_engine_services(resolved_project)
                if discovered_svcs:
                    on_found(discovered_svcs, discovered_svcs[0].location)

            platform_warnings.extend(disc_warnings)
            for w in disc_warnings:
                safe_emit("warning", {"message": w})

            if not discovered_svcs or (cancel_event and cancel_event.is_set()):
                return [], platform_warnings

            logging_client = ensure_logging_client()

            def on_resolved(batch_records: list[ServiceAccessRecord]) -> None:
                if not batch_records:
                    return
                with emit_lock:
                    counters["checked"] += len(batch_records)
                    total_now = counters["total"]
                    checked_now = counters["checked"]
                safe_emit(
                    "service_updated",
                    {
                        "platform": platform.value,
                        "services": [
                            self._serialize_access_record(r, include_latest_log=include_latest_log)
                            for r in batch_records
                        ],
                        "total_count": total_now,
                        "checked_count": checked_now,
                    },
                )

            platform_records, log_warnings = self._fetch_latest_logs_for_platform(
                logging_client,
                resolved_project,
                platform,
                discovered_svcs,
                window_start,
                now_utc,
                log_scope,
                on_records_resolved=on_resolved,
                on_progress=on_progress,
                cancel_event=cancel_event,
            )
            platform_warnings.extend(log_warnings)
            for w in log_warnings:
                safe_emit("warning", {"message": w})
            return platform_records, platform_warnings

        records: list[ServiceAccessRecord] = []
        warnings: list[str] = []

        if len(target_platforms) == 1:
            p_records, p_warnings = run_platform_pipeline(target_platforms[0])
            records.extend(p_records)
            warnings.extend(p_warnings)
        else:
            with ThreadPoolExecutor(max_workers=len(target_platforms)) as executor:
                futures = [executor.submit(run_platform_pipeline, p) for p in target_platforms]
                for future in as_completed(futures):
                    p_records, p_warnings = future.result()
                    records.extend(p_records)
                    warnings.extend(p_warnings)

        sorted_records = sort_service_records(records, sort_by)

        cloud_run_count = sum(1 for r in sorted_records if r.platform == Platform.CLOUD_RUN)
        app_engine_count = sum(1 for r in sorted_records if r.platform == Platform.APP_ENGINE)
        with_access = sum(1 for r in sorted_records if r.last_access_timestamp is not None)
        without_access = len(sorted_records) - with_access
        with_vulns = sum(1 for r in sorted_records if r.has_vulnerabilities is True)
        total_vulns = sum(r.vulnerability_count or 0 for r in sorted_records)

        summary = AccessReportSummary(
            total_services=len(sorted_records),
            cloud_run_services=cloud_run_count,
            app_engine_services=app_engine_count,
            services_with_recent_access=with_access,
            services_without_recent_access=without_access,
            services_with_vulnerabilities=with_vulns,
            total_vulnerabilities=total_vulns,
        )

        report = ServiceAccessReport(
            project_id=resolved_project,
            generated_at=now_utc,
            lookback_days=lookback_days,
            window_start=window_start,
            log_scope=log_scope,
            platforms_queried=target_platforms,
            summary=summary,
            services=sorted_records,
            warnings=warnings,
        )

        safe_emit(
            "complete",
            {
                "project_id": resolved_project,
                "generated_at": now_utc.isoformat(),
                "summary": {
                    "total_services": summary.total_services,
                    "cloud_run_services": summary.cloud_run_services,
                    "app_engine_services": summary.app_engine_services,
                    "services_with_recent_access": summary.services_with_recent_access,
                    "services_without_recent_access": summary.services_without_recent_access,
                    "services_with_vulnerabilities": summary.services_with_vulnerabilities,
                    "total_vulnerabilities": summary.total_vulnerabilities,
                },
                "warnings": warnings,
            },
        )
        return report

    def get_services_last_access(
        self,
        *,
        project_id: str | None = None,
        platforms: Sequence[Platform] | None = None,
        regions: Sequence[str] | str | None = None,
        lookback_days: int = 30,
        log_scope: LogScope = LogScope.REQUESTS,
        sort_by: SortOrder = SortOrder.LAST_ACCESS_DESC,
    ) -> ServiceAccessReport:
        """Discover services across requested platforms and retrieve each service's latest access date."""
        return self.stream_services_last_access(
            project_id=project_id,
            platforms=platforms,
            regions=regions,
            lookback_days=lookback_days,
            log_scope=log_scope,
            sort_by=sort_by,
        )

    def discover_services(
        self,
        *,
        project_id: str | None = None,
        platforms: Sequence[Platform] | None = None,
        regions: Sequence[str] | str | None = None,
        lookback_days: int = 30,
        log_scope: LogScope = LogScope.REQUESTS,
    ) -> dict[str, Any]:
        """Discover Cloud Run & App Engine services quickly without fetching logs yet.

        Ideal for App Engine Standard and other buffered proxies where short, stateless
        HTTP requests provide real incremental UI updates without SSE response buffering.
        """
        if lookback_days < 1 or lookback_days > 3650:
            raise ConfigurationError("lookback_days must be between 1 and 3650.")

        cred_project_id: str | None = None
        needs_real_client = (
            self._run_client is None
            or self._appengine_services_client is None
            or self._logging_client is None
        )
        if self._config.google_application_credentials and needs_real_client and not self._credentials_loaded:
            _, cred_project_id = self._get_credentials()
        else:
            cred_project_id = self._credentials_project_id

        resolved_project = resolve_project_id(
            project_id,
            config=self._config,
            credentials_project_id=cred_project_id,
        )
        target_platforms = list(dict.fromkeys(platforms or [Platform.CLOUD_RUN, Platform.APP_ENGINE]))

        parsed_regions = parse_regions_input(regions)
        if parsed_regions is None and self._config.cloud_run_regions:
            parsed_regions = parse_regions_input(self._config.cloud_run_regions)

        now_utc = to_utc_datetime(self._now_fn())
        assert now_utc is not None
        window_start = now_utc - timedelta(days=lookback_days)

        def _discover_one(platform: Platform) -> tuple[list[DiscoveredService], list[str]]:
            if platform == Platform.CLOUD_RUN:
                return self.discover_cloud_run_services(resolved_project, regions=parsed_regions)
            return self.discover_app_engine_services(resolved_project)

        discovered: list[DiscoveredService] = []
        warnings: list[str] = []
        if len(target_platforms) == 1:
            svcs, warns = _discover_one(target_platforms[0])
            discovered.extend(svcs)
            warnings.extend(warns)
        else:
            with ThreadPoolExecutor(max_workers=len(target_platforms)) as executor:
                futures = [executor.submit(_discover_one, p) for p in target_platforms]
                for future in as_completed(futures):
                    svcs, warns = future.result()
                    discovered.extend(svcs)
                    warnings.extend(warns)

        return {
            "project_id": resolved_project,
            "generated_at": now_utc.isoformat(),
            "lookback_days": lookback_days,
            "window_start": window_start.isoformat(),
            "log_scope": log_scope.value,
            "platforms_queried": [p.value for p in target_platforms],
            "services": [self._serialize_discovered_service(s) for s in discovered],
            "warnings": warnings,
        }

    def check_services_logs_step(
        self,
        *,
        project_id: str | None,
        platform: Platform,
        services: Sequence[DiscoveredService],
        lookback_days: int = 30,
        log_scope: LogScope = LogScope.REQUESTS,
        include_latest_log: bool = True,
        max_seconds: float = 10.0,
    ) -> dict[str, Any]:
        """Run a time-bounded batched exclusion sweep for a chunk of services on one platform.

        Returns newly resolved services plus any still-unresolved services so the caller
        can issue another short stateless HTTP call without hitting App Engine buffering
        or request timeout limits.
        """
        if lookback_days < 1 or lookback_days > 3650:
            raise ConfigurationError("lookback_days must be between 1 and 3650.")

        cred_project_id: str | None = None
        if self._config.google_application_credentials and self._logging_client is None and not self._credentials_loaded:
            _, cred_project_id = self._get_credentials()
        else:
            cred_project_id = self._credentials_project_id

        resolved_project = resolve_project_id(
            project_id,
            config=self._config,
            credentials_project_id=cred_project_id,
        )
        now_utc = to_utc_datetime(self._now_fn())
        assert now_utc is not None
        window_start = now_utc - timedelta(days=lookback_days)

        if not services:
            return {
                "project_id": resolved_project,
                "platform": platform.value,
                "resolved": [],
                "remaining": [],
                "done": True,
                "warnings": [],
            }

        try:
            logging_client = self._get_logging_client(resolved_project)
        except Exception as exc:
            raise AuthenticationError(
                f"Failed to initialize Cloud Logging client for project '{resolved_project}': {exc}"
            ) from exc

        unresolved: dict[tuple[Platform, str, str], DiscoveredService] = {
            _service_lookup_key(svc.platform, svc.service_name, svc.location): svc
            for svc in services
        }
        resolved_records: list[ServiceAccessRecord] = []
        warnings: list[str] = []
        max_empty_pages_per_round = 15
        started_at = time.monotonic()
        budget = max(1.0, min(max_seconds, 45.0))
        exhausted = False
        timed_out_budget = False
        rpc_calls = 0

        try:
            while unresolved:
                if rpc_calls > 0 and (time.monotonic() - started_at) >= budget:
                    timed_out_budget = True
                    break

                log_filter = build_batch_log_filter(
                    project_id=resolved_project,
                    platform=platform,
                    services=list(unresolved.values()),
                    window_start=window_start,
                    log_scope=log_scope,
                )
                page_token: str | None = None
                empty_pages = 0

                while unresolved:
                    if rpc_calls > 0 and (time.monotonic() - started_at) >= budget:
                        timed_out_budget = True
                        break

                    entries, next_page_token = self._fetch_logging_page(
                        logging_client,
                        resolved_project,
                        log_filter,
                        page_size=self._logging_page_size,
                        page_token=page_token,
                    )
                    rpc_calls += 1
                    newly_resolved = False

                    for entry in entries:
                        entry_key = _extract_entry_service_key(entry, platform)
                        if entry_key is None:
                            continue
                        matched_key = entry_key
                        if matched_key not in unresolved and platform == Platform.CLOUD_RUN:
                            fallback_key = _service_lookup_key(Platform.CLOUD_RUN, entry_key[2], None)
                            if fallback_key in unresolved:
                                matched_key = fallback_key
                        if matched_key not in unresolved:
                            continue

                        summary = extract_latest_log_summary(entry, platform)
                        if summary is not None:
                            svc_obj = unresolved.pop(matched_key)
                            resolved_records.append(
                                self._build_access_record(svc_obj, summary, now_utc)
                            )
                            newly_resolved = True

                    if not unresolved:
                        exhausted = True
                        break

                    if not next_page_token:
                        exhausted = True
                        break

                    if newly_resolved:
                        break

                    empty_pages += 1
                    if empty_pages >= max_empty_pages_per_round or next_page_token == "__more__":
                        warnings.append(
                            f"Stopped scanning {platform.value} logs after {empty_pages} "
                            f"non-matching page(s); {len(unresolved)} service(s) may still have "
                            "older logs inside the lookback window."
                        )
                        exhausted = True
                        break
                    page_token = next_page_token

                if exhausted or timed_out_budget:
                    break
        except Exception as exc:
            logger.warning(
                "Failed during step %s log fetch (%d unresolved service(s)): %s",
                platform.value,
                len(unresolved),
                exc,
            )
            for svc_obj in unresolved.values():
                resolved_records.append(
                    self._build_access_record(svc_obj, None, now_utc, error=str(exc))
                )
            unresolved.clear()
            exhausted = True

        remaining_payload: list[dict[str, Any]] = []
        if exhausted or not unresolved:
            for svc_obj in unresolved.values():
                resolved_records.append(self._build_access_record(svc_obj, None, now_utc))
            done = True
        else:
            remaining_payload = [
                self._serialize_discovered_service(svc_obj)
                for svc_obj in unresolved.values()
            ]
            done = False

        return {
            "project_id": resolved_project,
            "platform": platform.value,
            "resolved": [
                self._serialize_access_record(r, include_latest_log=include_latest_log)
                for r in resolved_records
            ],
            "remaining": remaining_payload,
            "done": done,
            "warnings": warnings,
        }
