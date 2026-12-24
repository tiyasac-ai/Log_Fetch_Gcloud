"""Unit tests for gcp_service (and optional FastAPI endpoint tests when FastAPI is installed)."""

from __future__ import annotations

import csv
import io
import json
import os
import py_compile
import tempfile
import unittest
from datetime import date, datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from config import AppConfig, ConfigLoadError, load_config
from gcp_service import (
    AuthenticationError,
    ConfigurationError,
    DiscoveredService,
    GCPLogAccessAnalyzer,
    LogScope,
    Platform,
    SortOrder,
    VulnerabilityFinding,
    build_batch_log_filter,
    build_log_filter,
    check_runtime_eos_vulnerability,
    compute_fix_availability,
    extract_latest_log_summary,
    load_gcp_credentials,
    normalize_container_image_uri,
    parse_cloud_run_service_name,
    parse_container_analysis_occurrences,
    parse_regions_input,
    render_report_csv,
    resolve_project_id,
    validate_project_id,
)


class _InvalidArgument(Exception):
    code = 400


class _ResourceExhausted(Exception):
    code = 429


class _PermissionDenied(Exception):
    code = 403


class _FakePager(list):
    def __init__(self, items, unreachable=None):
        super().__init__(items)
        self.unreachable = unreachable or []


class _FakeRunClient:
    def __init__(self, by_parent: dict[str, list], reject_wildcard: bool = False):
        self.by_parent = by_parent
        self.reject_wildcard = reject_wildcard
        self.calls: list[str] = []

    def list_services(self, request: dict):
        parent = request["parent"]
        self.calls.append(parent)
        if self.reject_wildcard and parent.endswith("/locations/-"):
            raise _InvalidArgument("Wildcard '-' location is not supported.")
        return _FakePager(self.by_parent.get(parent, []))


class _FakeRunRevisionsClient:
    def __init__(self, by_name: dict[str, Any]):
        self.by_name = by_name
        self.calls: list[str] = []

    def get_revision(self, request: dict):
        name = request["name"]
        self.calls.append(name)
        if name not in self.by_name:
            raise KeyError(f"Revision not found: {name}")
        return self.by_name[name]


class _FakeAppEngineServicesClient:
    def __init__(self, services: list | None = None, error: Exception | None = None):
        self.services = services or []
        self.error = error

    def list_services(self, request: dict):
        if self.error:
            raise self.error
        return list(self.services)


class _FakeAppEngineAppsClient:
    def __init__(self, location_id: str = "us-central", default_hostname: str = "demo-proj.uc.r.appspot.com"):
        self.location_id = location_id
        self.default_hostname = default_hostname

    def get_application(self, request: dict):
        return SimpleNamespace(
            location_id=self.location_id,
            default_hostname=self.default_hostname,
        )


class _FakeAppEngineVersionsClient:
    def __init__(self, by_name: dict[str, Any] | None = None, by_parent: dict[str, list] | None = None):
        self.by_name = by_name or {}
        self.by_parent = by_parent or {}
        self.calls: list[str] = []

    def get_version(self, request: dict):
        name = request["name"]
        self.calls.append(name)
        if name not in self.by_name:
            raise KeyError(f"Version not found: {name}")
        return self.by_name[name]

    def list_versions(self, request: dict):
        self.calls.append(request["parent"])
        return list(self.by_parent.get(request["parent"], []))


class _FakeLoggingClient:
    def __init__(self, entries_by_service: dict[str, list], fail_once_for: set[str] | None = None):
        self.entries_by_service = entries_by_service
        self.fail_once_for = set(fail_once_for or ())
        self.seen_filters: list[str] = []

    def list_entries(self, *, filter_: str, order_by: str, page_size: int, max_results: int, page_token=None):
        assert order_by == "timestamp desc"
        assert page_size >= 1
        assert max_results == page_size
        self.seen_filters.append(filter_)

        for svc_name in list(self.fail_once_for):
            if f'"{svc_name}"' in filter_:
                self.fail_once_for.remove(svc_name)
                raise _ResourceExhausted("Quota exceeded")

        matched: list = []
        for svc_name, entries in self.entries_by_service.items():
            if f'service_name="{svc_name}"' in filter_ or f'module_id="{svc_name}"' in filter_:
                for entry in entries:
                    labels = getattr(getattr(entry, "resource", None), "labels", None) or {}
                    loc = labels.get("location")
                    if 'resource.type="cloud_run_revision"' in filter_ and loc:
                        if f'resource.labels.location="{loc}"' not in filter_:
                            continue
                    matched.append(entry)
        matched.sort(key=lambda e: e.timestamp, reverse=True)
        return iter(matched[:max_results])


class ValidationAndFilterTests(unittest.TestCase):
    def test_validate_project_id(self):
        self.assertEqual(validate_project_id(" my-prod-proj-1 "), "my-prod-proj-1")
        with self.assertRaises(ConfigurationError):
            validate_project_id("INVALID_PROJECT")
        with self.assertRaises(ConfigurationError):
            validate_project_id("short")

    def test_parse_regions_input(self):
        self.assertEqual(
            parse_regions_input(["us-central1,europe-west1", "us-central1"]),
            ["us-central1", "europe-west1"],
        )
        self.assertIsNone(parse_regions_input(None))
        with self.assertRaises(ConfigurationError):
            parse_regions_input("bad_region!")

    def test_parse_cloud_run_service_name(self):
        loc, svc = parse_cloud_run_service_name(
            "projects/demo-proj/locations/europe-west1/services/orders-api"
        )
        self.assertEqual(loc, "europe-west1")
        self.assertEqual(svc, "orders-api")

    def test_build_log_filter_cloud_run_requests_and_all(self):
        svc = DiscoveredService(
            platform=Platform.CLOUD_RUN,
            service_name='billing"api',
            location="us-central1",
        )
        cutoff = datetime(2026, 11, 8, 12, 0, 0, tzinfo=timezone.utc)

        req_filter = build_log_filter("demo-proj", svc, cutoff, LogScope.REQUESTS)
        self.assertIn('resource.type="cloud_run_revision"', req_filter)
        self.assertIn('resource.labels.service_name="billing\\"api"', req_filter)
        self.assertIn('resource.labels.location="us-central1"', req_filter)
        self.assertIn('logName="projects/demo-proj/logs/run.googleapis.com%2Frequests"', req_filter)
        self.assertIn('timestamp >= "2026-11-08T12:00:00.000000Z"', req_filter)

        all_filter = build_log_filter("demo-proj", svc, cutoff, LogScope.ALL)
        self.assertNotIn("logName=", all_filter)

    def test_build_log_filter_app_engine(self):
        svc = DiscoveredService(platform=Platform.APP_ENGINE, service_name="default")
        cutoff = datetime(2026, 11, 8, 12, 0, 0, tzinfo=timezone.utc)

        req_filter = build_log_filter("demo-proj", svc, cutoff, LogScope.REQUESTS)
        self.assertIn('resource.type="gae_app"', req_filter)
        self.assertIn('resource.labels.module_id="default"', req_filter)
        self.assertIn("appengine.googleapis.com%2Frequest_log", req_filter)
        self.assertIn("appengine.googleapis.com%2Fnginx.request", req_filter)

    def test_extract_latest_log_summary_cloud_run_and_app_engine_standard(self):
        cr_entry = SimpleNamespace(
            timestamp=datetime(2026, 12, 8, 16, 45, 0, tzinfo=timezone.utc),
            log_name="projects/demo-proj/logs/run.googleapis.com%2Frequests",
            severity="INFO",
            http_request={
                "requestMethod": "GET",
                "status": 200,
                "requestUrl": "https://billing.run.app/health",
            },
            payload=None,
            resource=SimpleNamespace(labels={"revision_name": "billing-00005"}),
        )
        cr_summary = extract_latest_log_summary(cr_entry, Platform.CLOUD_RUN)
        assert cr_summary is not None
        self.assertEqual(cr_summary.http_method, "GET")
        self.assertEqual(cr_summary.http_status, 200)
        self.assertEqual(cr_summary.revision_or_version, "billing-00005")

        gae_entry = SimpleNamespace(
            timestamp=datetime(2026, 12, 4, 9, 15, 0, tzinfo=timezone.utc),
            log_name="projects/demo-proj/logs/appengine.googleapis.com%2Frequest_log",
            severity="INFO",
            http_request=None,
            payload={
                "method": "POST",
                "status": 201,
                "host": "demo-proj.uc.r.appspot.com",
                "resource": "/tasks/run",
                "versionId": "20261201t090000",
            },
            resource=SimpleNamespace(labels={"module_id": "default"}),
        )
        gae_summary = extract_latest_log_summary(gae_entry, Platform.APP_ENGINE)
        assert gae_summary is not None
        self.assertEqual(gae_summary.http_method, "POST")
        self.assertEqual(gae_summary.http_status, 201)
        self.assertEqual(gae_summary.request_url, "https://demo-proj.uc.r.appspot.com/tasks/run")
        self.assertEqual(gae_summary.revision_or_version, "20261201t090000")


class AnalyzerEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.fixed_now = datetime(2026, 12, 8, 18, 0, 0, tzinfo=timezone.utc)

    def test_combined_cloud_run_and_app_engine_report_and_csv(self):
        run_client = _FakeRunClient(
            by_parent={
                "projects/demo-proj/locations/-": [
                    SimpleNamespace(
                        name="projects/demo-proj/locations/us-central1/services/billing-api",
                        uri="https://billing-api-uc.a.run.app",
                        update_time=datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc),
                    ),
                    SimpleNamespace(
                        name="projects/demo-proj/locations/europe-west1/services/idle-worker",
                        uri="https://idle-worker-ew.a.run.app",
                        update_time=datetime(2026, 9, 1, 10, 0, 0, tzinfo=timezone.utc),
                    ),
                ]
            }
        )
        ae_services_client = _FakeAppEngineServicesClient(
            services=[
                SimpleNamespace(id="default", name="apps/demo-proj/services/default"),
                SimpleNamespace(id="admin", name="apps/demo-proj/services/admin"),
            ]
        )
        ae_apps_client = _FakeAppEngineAppsClient()
        logging_client = _FakeLoggingClient(
            entries_by_service={
                "billing-api": [
                    SimpleNamespace(
                        timestamp=datetime(2026, 12, 8, 16, 0, 0, tzinfo=timezone.utc),
                        log_name="projects/demo-proj/logs/run.googleapis.com%2Frequests",
                        severity="INFO",
                        http_request={"requestMethod": "GET", "status": 200, "requestUrl": "/invoices"},
                        payload=None,
                        resource=SimpleNamespace(
                            labels={
                                "service_name": "billing-api",
                                "location": "us-central1",
                                "revision_name": "billing-api-00012",
                            }
                        ),
                    )
                ],
                "default": [
                    SimpleNamespace(
                        timestamp=datetime(2026, 12, 4, 18, 0, 0, tzinfo=timezone.utc),
                        log_name="projects/demo-proj/logs/appengine.googleapis.com%2Frequest_log",
                        severity="INFO",
                        http_request=None,
                        payload={"method": "POST", "status": 204, "resource": "/hook"},
                        resource=SimpleNamespace(labels={"module_id": "default", "version_id": "v12"}),
                    )
                ],
                "admin": [
                    SimpleNamespace(
                        timestamp=datetime(2026, 11, 28, 18, 0, 0, tzinfo=timezone.utc),
                        log_name="projects/demo-proj/logs/appengine.googleapis.com%2Fnginx.request",
                        severity="INFO",
                        http_request={"requestMethod": "GET", "status": 200, "requestUrl": "/admin"},
                        payload=None,
                        resource=SimpleNamespace(labels={"module_id": "admin", "version_id": "v3"}),
                    )
                ],
            },
            fail_once_for={"billing-api"},
        )

        analyzer = GCPLogAccessAnalyzer(
            config=AppConfig(project_id="demo-proj"),
            run_client=run_client,
            appengine_services_client=ae_services_client,
            appengine_apps_client=ae_apps_client,
            logging_client=logging_client,
            logging_min_interval_seconds=0.0,
            now_fn=lambda: self.fixed_now,
            sleep_fn=lambda _: None,
        )

        report = analyzer.get_services_last_access(
            project_id="demo-proj",
            lookback_days=30,
            sort_by=SortOrder.LAST_ACCESS_DESC,
        )

        self.assertEqual(report.summary.total_services, 4)
        self.assertEqual(report.summary.cloud_run_services, 2)
        self.assertEqual(report.summary.app_engine_services, 2)
        self.assertEqual(report.summary.services_with_recent_access, 3)
        self.assertEqual(report.summary.services_without_recent_access, 1)
        self.assertEqual(report.warnings, [])

        # Order: billing-api (Dec 8), default (Dec 4), admin (Nov 28), idle-worker (None)
        self.assertEqual(
            [s.service_name for s in report.services],
            ["billing-api", "default", "admin", "idle-worker"],
        )
        self.assertEqual(report.services[0].last_access_date, "2026-12-08")
        self.assertEqual(report.services[0].days_since_last_access, 0)
        self.assertEqual(report.services[1].url, "https://demo-proj.uc.r.appspot.com")
        self.assertEqual(report.services[1].days_since_last_access, 4)
        self.assertEqual(report.services[2].url, "https://admin-dot-demo-proj.uc.r.appspot.com")
        self.assertIsNone(report.services[3].last_access_date)

        # Verify ascending sort puts stale/never-accessed services first
        asc_report = analyzer.get_services_last_access(
            project_id="demo-proj",
            lookback_days=30,
            sort_by=SortOrder.LAST_ACCESS_ASC,
        )
        self.assertEqual(
            [s.service_name for s in asc_report.services],
            ["idle-worker", "admin", "default", "billing-api"],
        )

        # Verify CSV export
        csv_text = render_report_csv(report)
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[0]["service_name"], "billing-api")
        self.assertEqual(rows[0]["last_access_date"], "2026-12-08")
        self.assertEqual(rows[3]["service_name"], "idle-worker")
        self.assertEqual(rows[3]["last_access_date"], "")

    def test_cloud_run_wildcard_fallback_and_partial_app_engine_error(self):
        run_client = _FakeRunClient(
            by_parent={
                "projects/demo-proj/locations/us-central1": [
                    SimpleNamespace(
                        name="projects/demo-proj/locations/us-central1/services/web-frontend",
                        uri="https://web-frontend-uc.a.run.app",
                        update_time=None,
                    )
                ]
            },
            reject_wildcard=True,
        )
        ae_services_client = _FakeAppEngineServicesClient(
            error=_PermissionDenied("App Engine Admin API disabled")
        )
        logging_client = _FakeLoggingClient(entries_by_service={})

        analyzer = GCPLogAccessAnalyzer(
            config=AppConfig(project_id="demo-proj"),
            run_client=run_client,
            appengine_services_client=ae_services_client,
            appengine_apps_client=_FakeAppEngineAppsClient(),
            logging_client=logging_client,
            logging_min_interval_seconds=0.0,
            now_fn=lambda: self.fixed_now,
            sleep_fn=lambda _: None,
        )
        # Override dynamic region discovery so test stays completely offline/deterministic.
        analyzer._discover_cloud_run_regions_dynamic = lambda _proj: ["us-central1", "europe-west1"]

        report = analyzer.get_services_last_access(project_id="demo-proj")

        self.assertEqual(report.summary.total_services, 1)
        self.assertEqual(report.services[0].service_name, "web-frontend")
        self.assertEqual(report.services[0].location, "us-central1")
        self.assertEqual(len(report.warnings), 1)
        self.assertIn("App Engine", report.warnings[0])

    def test_app_py_compiles_cleanly(self):
        app_path = Path(__file__).resolve().parent.parent / "app.py"
        py_compile.compile(str(app_path), doraise=True)

    def test_dashboard_html_and_config_summary_never_exposes_credentials(self):
        import asyncio
        import app as fastapi_app

        html_resp = asyncio.run(fastapi_app.dashboard())
        self.assertEqual(html_resp.status_code, 200)
        self.assertIn(b"GCP Services", html_resp.body)
        self.assertIn(b"/api/v1/services/discover", html_resp.body)
        self.assertIn(b"/api/v1/services/check-logs", html_resp.body)

        fav_resp = asyncio.run(fastapi_app.favicon())
        self.assertEqual(fav_resp.status_code, 204)

        summary = asyncio.run(fastapi_app.config_summary())
        self.assertIn("project_id", summary)
        self.assertNotIn("google_application_credentials", summary)

    def test_client_getters_do_not_deadlock_with_adc_credentials(self):
        """Regression test: calling client getters when google_application_credentials is None
        must not self-deadlock on _client_lock."""
        import sys
        import threading

        analyzer = GCPLogAccessAnalyzer(
            config=AppConfig(project_id="demo-proj", google_application_credentials=None),
        )

        fake_run_mod = SimpleNamespace(ServicesClient=lambda **kw: ("run", kw))
        fake_ae_mod = SimpleNamespace(
            ServicesClient=lambda **kw: ("ae_svc", kw),
            ApplicationsClient=lambda **kw: ("ae_app", kw),
        )
        fake_logging_mod = SimpleNamespace(Client=lambda **kw: ("log", kw))
        fake_cloud_pkg = SimpleNamespace(
            run_v2=fake_run_mod,
            appengine_admin_v1=fake_ae_mod,
            logging=fake_logging_mod,
        )

        results: dict[str, object] = {}
        done = threading.Event()

        def worker():
            with mock.patch.dict(
                sys.modules,
                {
                    "google.cloud": fake_cloud_pkg,
                    "google.cloud.run_v2": fake_run_mod,
                    "google.cloud.appengine_admin_v1": fake_ae_mod,
                    "google.cloud.logging": fake_logging_mod,
                },
            ):
                results["run"] = analyzer._get_run_client()
                results["ae_svc"] = analyzer._get_appengine_services_client()
                results["ae_app"] = analyzer._get_appengine_apps_client()
                results["log"] = analyzer._get_logging_client("demo-proj")
            done.set()

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        self.assertTrue(done.wait(timeout=3.0), "Client getters deadlocked on _client_lock!")
        self.assertEqual(results["run"], ("run", {}))
        self.assertEqual(results["ae_svc"], ("ae_svc", {}))
        self.assertEqual(results["ae_app"], ("ae_app", {}))
        self.assertEqual(results["log"], ("log", {"project": "demo-proj"}))

    def test_discover_and_check_logs_step_stateless_flow(self):
        run_client = _FakeRunClient(
            by_parent={
                "projects/demo-proj/locations/-": [
                    SimpleNamespace(
                        name="projects/demo-proj/locations/us-central1/services/svc-a",
                        uri="https://svc-a.run.app",
                        update_time=None,
                    ),
                    SimpleNamespace(
                        name="projects/demo-proj/locations/us-central1/services/svc-b",
                        uri="https://svc-b.run.app",
                        update_time=None,
                    ),
                ]
            }
        )
        ae_services_client = _FakeAppEngineServicesClient(
            services=[SimpleNamespace(id="default", name="apps/demo-proj/services/default")]
        )
        logging_client = _FakeLoggingClient(
            entries_by_service={
                "svc-a": [
                    SimpleNamespace(
                        timestamp=datetime(2026, 12, 8, 17, 0, 0, tzinfo=timezone.utc),
                        log_name="projects/demo-proj/logs/run.googleapis.com%2Frequests",
                        severity="INFO",
                        http_request={"requestMethod": "GET", "status": 200},
                        payload=None,
                        resource=SimpleNamespace(
                            labels={"service_name": "svc-a", "location": "us-central1"}
                        ),
                    )
                ]
            }
        )
        analyzer = GCPLogAccessAnalyzer(
            config=AppConfig(project_id="demo-proj"),
            run_client=run_client,
            appengine_services_client=ae_services_client,
            appengine_apps_client=_FakeAppEngineAppsClient(),
            logging_client=logging_client,
            logging_min_interval_seconds=0.0,
            now_fn=lambda: self.fixed_now,
            sleep_fn=lambda _: None,
        )

        discovered = analyzer.discover_services(project_id="demo-proj")
        self.assertEqual(discovered["project_id"], "demo-proj")
        self.assertEqual(len(discovered["services"]), 3)
        self.assertTrue(all(s["status"] == "pending" for s in discovered["services"]))

        cr_batch = [
            DiscoveredService(
                platform=Platform.CLOUD_RUN,
                service_name=s["service_name"],
                location=s["location"],
                url=s["url"],
            )
            for s in discovered["services"]
            if s["platform"] == "cloud_run"
        ]
        step = analyzer.check_services_logs_step(
            project_id="demo-proj",
            platform=Platform.CLOUD_RUN,
            services=cr_batch,
            lookback_days=30,
            log_scope=LogScope.REQUESTS,
            max_seconds=10.0,
        )
        self.assertTrue(step["done"])
        self.assertEqual(step["remaining"], [])
        by_name = {s["service_name"]: s for s in step["resolved"]}
        self.assertEqual(by_name["svc-a"]["last_access_date"], "2026-12-08")
        self.assertEqual(by_name["svc-a"]["status"], "checked")
        self.assertIsNone(by_name["svc-b"]["last_access_date"])
        self.assertEqual(by_name["svc-b"]["status"], "checked")

    def test_deployed_by_extracted_for_cloud_run_and_app_engine_and_exported_to_csv(self):
        run_client = _FakeRunClient(
            by_parent={
                "projects/demo-proj/locations/-": [
                    SimpleNamespace(
                        name="projects/demo-proj/locations/us-central1/services/billing-api",
                        uri="https://billing-uc.a.run.app",
                        update_time=datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc),
                        creator="creator@example.com",
                        last_modifier="deployer@example.com",
                    ),
                    SimpleNamespace(
                        name="projects/demo-proj/locations/us-central1/services/legacy-api",
                        uri="https://legacy-uc.a.run.app",
                        update_time=datetime(2026, 11, 15, 8, 0, 0, tzinfo=timezone.utc),
                        creator="founder@example.com",
                        last_modifier="",
                    ),
                ]
            }
        )
        ae_services_client = _FakeAppEngineServicesClient(
            services=[
                SimpleNamespace(
                    id="default",
                    name="apps/demo-proj/services/default",
                    split=SimpleNamespace(allocations={"v2": 1.0}),
                ),
                SimpleNamespace(
                    id="worker",
                    name="apps/demo-proj/services/worker",
                    split=SimpleNamespace(allocations={}),
                ),
            ]
        )
        ae_versions_client = _FakeAppEngineVersionsClient(
            by_name={
                "apps/demo-proj/services/default/versions/v2": SimpleNamespace(
                    id="v2",
                    created_by="gae-deployer@example.com",
                    create_time=datetime(2026, 12, 5, 14, 30, 0, tzinfo=timezone.utc),
                )
            },
            by_parent={
                "apps/demo-proj/services/worker": [
                    SimpleNamespace(
                        id="v1",
                        created_by="old-deployer@example.com",
                        create_time=datetime(2026, 10, 1, 12, 0, 0, tzinfo=timezone.utc),
                    ),
                    SimpleNamespace(
                        id="v3",
                        created_by="worker-ci@demo-proj.iam.gserviceaccount.com",
                        create_time=datetime(2026, 12, 7, 9, 0, 0, tzinfo=timezone.utc),
                    ),
                ]
            },
        )
        logging_client = _FakeLoggingClient(entries_by_service={})

        analyzer = GCPLogAccessAnalyzer(
            config=AppConfig(project_id="demo-proj"),
            run_client=run_client,
            appengine_services_client=ae_services_client,
            appengine_apps_client=_FakeAppEngineAppsClient(),
            appengine_versions_client=ae_versions_client,
            logging_client=logging_client,
            logging_min_interval_seconds=0.0,
            now_fn=lambda: self.fixed_now,
            sleep_fn=lambda _: None,
        )

        # Verify full report + CSV export includes deployed_by for both platforms
        report = analyzer.get_services_last_access(project_id="demo-proj")
        by_name = {s.service_name: s for s in report.services}
        self.assertEqual(by_name["billing-api"].deployed_by, "deployer@example.com")
        self.assertEqual(by_name["legacy-api"].deployed_by, "founder@example.com")
        self.assertEqual(by_name["default"].deployed_by, "gae-deployer@example.com")
        self.assertEqual(
            by_name["default"].last_deployed_at,
            datetime(2026, 12, 5, 14, 30, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(
            by_name["worker"].deployed_by,
            "worker-ci@demo-proj.iam.gserviceaccount.com",
        )

        csv_text = render_report_csv(report)
        reader = csv.DictReader(io.StringIO(csv_text))
        self.assertIn("deployed_by", reader.fieldnames or [])
        csv_by_name = {row["service_name"]: row for row in reader}
        self.assertEqual(csv_by_name["billing-api"]["deployed_by"], "deployer@example.com")
        self.assertEqual(csv_by_name["legacy-api"]["deployed_by"], "founder@example.com")
        self.assertEqual(csv_by_name["default"]["deployed_by"], "gae-deployer@example.com")
        self.assertEqual(
            csv_by_name["worker"]["deployed_by"],
            "worker-ci@demo-proj.iam.gserviceaccount.com",
        )

        # Verify stateless discover + check-logs preserves deployed_by end-to-end
        discovered = analyzer.discover_services(project_id="demo-proj")
        disc_by_name = {s["service_name"]: s for s in discovered["services"]}
        self.assertEqual(disc_by_name["billing-api"]["deployed_by"], "deployer@example.com")
        self.assertEqual(disc_by_name["default"]["deployed_by"], "gae-deployer@example.com")

        step = analyzer.check_services_logs_step(
            project_id="demo-proj",
            platform=Platform.APP_ENGINE,
            services=[
                DiscoveredService(
                    platform=Platform.APP_ENGINE,
                    service_name="default",
                    location="us-central",
                    url=disc_by_name["default"]["url"],
                    deployed_by=disc_by_name["default"]["deployed_by"],
                )
            ],
        )
        self.assertEqual(step["resolved"][0]["deployed_by"], "gae-deployer@example.com")

        # Verify dashboard HTML wires deployed_by into CSV export & UI
        html = (Path(__file__).resolve().parent.parent / "templates" / "index.html").read_text(
            encoding="utf-8"
        )
        self.assertIn('"deployed_by"', html)
        self.assertIn("item.deployed_by", html)

    def test_vulnerability_helpers_normalize_parse_and_eos(self):
        self.assertEqual(
            normalize_container_image_uri(
                "us-central1-docker.pkg.dev/demo-proj/repo/api@sha256:abc",
                "fallback-proj",
            ),
            ("https://us-central1-docker.pkg.dev/demo-proj/repo/api@sha256:abc", "demo-proj"),
        )
        self.assertEqual(
            normalize_container_image_uri("gcr.io/other-proj/worker@sha256:def", "demo-proj"),
            ("https://gcr.io/other-proj/worker@sha256:def", "other-proj"),
        )
        self.assertIsNone(normalize_container_image_uri("nginx:latest", "demo-proj"))

        findings = parse_container_analysis_occurrences(
            [
                {
                    "noteName": "projects/goog-vulnz/notes/CVE-2025-0001",
                    "vulnerability": {
                        "effectiveSeverity": "CRITICAL",
                        "cvssScore": 9.8,
                        "packageIssue": [
                            {
                                "affectedPackage": "openssl",
                                "affectedVersion": {"fullName": "3.0.11"},
                                "fixedVersion": {"fullName": "3.0.13"},
                            }
                        ],
                    },
                },
                {
                    "noteName": "projects/goog-vulnz/notes/CVE-2025-0002",
                    "vulnerability": {
                        "severity": "HIGH",
                        "cvssv3": {"baseScore": 7.5},
                        "packageIssue": [
                            {
                                "affectedLocation": {
                                    "package": "urllib3",
                                    "version": {"name": "1.26.5"},
                                },
                                "fixedLocation": {
                                    "package": "urllib3",
                                    "version": {"name": "1.26.19"},
                                },
                            }
                        ],
                    },
                },
            ],
            service_version="billing-00012-abc",
        )
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].id, "CVE-2025-0001")
        self.assertEqual(findings[0].package, "openssl")
        self.assertEqual(findings[0].affected_version, "3.0.11")
        self.assertEqual(findings[0].fixed_version, "3.0.13")
        self.assertEqual(findings[1].package, "urllib3")
        self.assertEqual(findings[1].affected_version, "1.26.5")

        eos = check_runtime_eos_vulnerability("python39", "v1 (python39)", date(2026, 12, 18))
        self.assertIsNotNone(eos)
        assert eos is not None
        self.assertEqual(eos.severity, "HIGH")
        self.assertEqual(eos.id, "EOS_RUNTIME:python39")
        self.assertIsNone(
            check_runtime_eos_vulnerability("python312", "v2 (python312)", date(2026, 12, 18))
        )

    def test_vulnerabilities_end_to_end_cloud_run_app_engine_and_csv_and_ui_sorting(self):
        img_vuln = "us-central1-docker.pkg.dev/demo-proj/repo/billing@sha256:1111"
        img_clean = "us-central1-docker.pkg.dev/demo-proj/repo/clean@sha256:2222"
        img_ae_flex = "gcr.io/demo-proj/flex-app@sha256:3333"

        run_client = _FakeRunClient(
            by_parent={
                "projects/demo-proj/locations/-": [
                    SimpleNamespace(
                        name="projects/demo-proj/locations/us-central1/services/billing-api",
                        uri="https://billing-uc.a.run.app",
                        update_time=datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc),
                        last_modifier="alice@example.com",
                        traffic_statuses=[
                            SimpleNamespace(
                                percent=80,
                                revision="projects/demo-proj/locations/us-central1/services/billing-api/revisions/billing-api-00012-abc",
                            ),
                            SimpleNamespace(
                                percent=20,
                                revision="projects/demo-proj/locations/us-central1/services/billing-api/revisions/billing-api-00011-xyz",
                            ),
                        ],
                        template=SimpleNamespace(
                            containers=[SimpleNamespace(image="us-central1-docker.pkg.dev/demo-proj/repo/billing:latest")]
                        ),
                    ),
                    SimpleNamespace(
                        name="projects/demo-proj/locations/us-central1/services/healthy-api",
                        uri="https://healthy-uc.a.run.app",
                        update_time=datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc),
                        last_modifier="bob@example.com",
                        latest_ready_revision="projects/demo-proj/locations/us-central1/services/healthy-api/revisions/healthy-api-00003-ok",
                        template=SimpleNamespace(
                            containers=[SimpleNamespace(image=img_clean)]
                        ),
                    ),
                ]
            }
        )
        run_revisions_client = _FakeRunRevisionsClient(
            by_name={
                "projects/demo-proj/locations/us-central1/services/billing-api/revisions/billing-api-00012-abc": SimpleNamespace(
                    containers=[SimpleNamespace(image=img_vuln)]
                ),
                "projects/demo-proj/locations/us-central1/services/billing-api/revisions/billing-api-00011-xyz": SimpleNamespace(
                    containers=[SimpleNamespace(image=img_clean)]
                ),
            }
        )
        ae_services_client = _FakeAppEngineServicesClient(
            services=[
                SimpleNamespace(
                    id="default",
                    name="apps/demo-proj/services/default",
                    split=SimpleNamespace(allocations={"v-old": 0.5, "v-new": 0.5}),
                ),
                SimpleNamespace(
                    id="flex-svc",
                    name="apps/demo-proj/services/flex-svc",
                    split=SimpleNamespace(allocations={"v-flex": 1.0}),
                ),
            ]
        )
        ae_versions_client = _FakeAppEngineVersionsClient(
            by_name={
                "apps/demo-proj/services/default/versions/v-old": SimpleNamespace(
                    id="v-old",
                    runtime="python39",
                    created_by="legacy@example.com",
                    create_time=datetime(2025, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
                ),
                "apps/demo-proj/services/default/versions/v-new": SimpleNamespace(
                    id="v-new",
                    runtime="python312",
                    created_by="modern@example.com",
                    create_time=datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc),
                ),
                "apps/demo-proj/services/flex-svc/versions/v-flex": SimpleNamespace(
                    id="v-flex",
                    runtime="custom",
                    created_by="flex@example.com",
                    create_time=datetime(2026, 12, 5, 0, 0, 0, tzinfo=timezone.utc),
                    deployment=SimpleNamespace(
                        container=SimpleNamespace(image=img_ae_flex)
                    ),
                ),
            }
        )

        def fake_vuln_fetcher(registry_project: str, resource_url: str) -> list[dict]:
            if resource_url == f"https://{img_vuln}":
                return [
                    {
                        "noteName": "projects/goog-vulnz/notes/CVE-2025-1001",
                        "vulnerability": {
                            "effectiveSeverity": "CRITICAL",
                            "cvssScore": 9.8,
                            "packageIssue": [
                                {
                                    "affectedPackage": "openssl",
                                    "affectedVersion": {"fullName": "3.0.11"},
                                    "fixedVersion": {"fullName": "3.0.13"},
                                }
                            ],
                        },
                    },
                    {
                        "noteName": "projects/goog-vulnz/notes/CVE-2025-1002",
                        "vulnerability": {
                            "effectiveSeverity": "HIGH",
                            "cvssScore": 7.4,
                            "packageIssue": [
                                {
                                    "affectedPackage": "zlib",
                                    "affectedVersion": {"fullName": "1.2.11"},
                                }
                            ],
                        },
                    },
                ]
            if resource_url == f"https://{img_ae_flex}":
                return [
                    {
                        "noteName": "projects/goog-vulnz/notes/CVE-2025-2001",
                        "vulnerability": {
                            "effectiveSeverity": "MEDIUM",
                            "cvssScore": 5.3,
                            "packageIssue": [
                                {
                                    "affectedPackage": "curl",
                                    "affectedVersion": {"fullName": "7.88.1"},
                                }
                            ],
                        },
                    }
                ]
            return []

        analyzer = GCPLogAccessAnalyzer(
            config=AppConfig(project_id="demo-proj"),
            run_client=run_client,
            run_revisions_client=run_revisions_client,
            appengine_services_client=ae_services_client,
            appengine_apps_client=_FakeAppEngineAppsClient(),
            appengine_versions_client=ae_versions_client,
            logging_client=_FakeLoggingClient(entries_by_service={}),
            vulnerability_fetcher=fake_vuln_fetcher,
            logging_min_interval_seconds=0.0,
            now_fn=lambda: datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc),
            sleep_fn=lambda _: None,
        )

        report = analyzer.get_services_last_access(project_id="demo-proj")
        self.assertEqual(report.summary.services_with_vulnerabilities, 3)
        self.assertEqual(report.summary.total_vulnerabilities, 4)
        self.assertEqual(report.summary.services_with_fixes_available, 2)
        self.assertEqual(report.summary.services_without_fixes, 1)

        by_name = {s.service_name: s for s in report.services}

        # Cloud Run billing-api: 1 fixable (openssl) + 1 unfixable (zlib) -> partial
        self.assertTrue(by_name["billing-api"].has_vulnerabilities)
        self.assertEqual(by_name["billing-api"].vulnerability_count, 2)
        self.assertEqual(by_name["billing-api"].fixable_vulnerability_count, 1)
        self.assertEqual(by_name["billing-api"].unfixable_vulnerability_count, 1)
        self.assertEqual(by_name["billing-api"].fix_availability, "partial")
        self.assertEqual(by_name["billing-api"].vulnerable_versions, ("billing-api-00012-abc",))
        self.assertEqual(
            by_name["billing-api"].vulnerability_severity_counts,
            {"CRITICAL": 1, "HIGH": 1},
        )

        # Cloud Run healthy-api: scanned clean
        self.assertFalse(by_name["healthy-api"].has_vulnerabilities)
        self.assertEqual(by_name["healthy-api"].vulnerability_count, 0)
        self.assertEqual(by_name["healthy-api"].fixable_vulnerability_count, 0)
        self.assertEqual(by_name["healthy-api"].unfixable_vulnerability_count, 0)
        self.assertIsNone(by_name["healthy-api"].fix_availability)
        self.assertEqual(by_name["healthy-api"].vulnerable_versions, ())
        self.assertEqual(by_name["healthy-api"].vulnerability_scan_status, "scanned")

        # App Engine default: v-old (python39 EOS) flagged; upgradeable -> all
        self.assertTrue(by_name["default"].has_vulnerabilities)
        self.assertEqual(by_name["default"].vulnerability_count, 1)
        self.assertEqual(by_name["default"].fix_availability, "all")
        self.assertEqual(by_name["default"].fixable_vulnerability_count, 1)
        self.assertEqual(by_name["default"].unfixable_vulnerability_count, 0)
        self.assertEqual(by_name["default"].vulnerable_versions, ("v-old (python39)",))

        # App Engine Flex containerized version: 1 CVE with no fix -> none
        self.assertTrue(by_name["flex-svc"].has_vulnerabilities)
        self.assertEqual(by_name["flex-svc"].vulnerability_count, 1)
        self.assertEqual(by_name["flex-svc"].fix_availability, "none")
        self.assertEqual(by_name["flex-svc"].fixable_vulnerability_count, 0)
        self.assertEqual(by_name["flex-svc"].unfixable_vulnerability_count, 1)
        self.assertEqual(by_name["flex-svc"].vulnerable_versions, ("v-flex (custom)",))

        # Verify CSV export columns & values
        csv_text = render_report_csv(report)
        reader = csv.DictReader(io.StringIO(csv_text))
        for col in (
            "has_vulnerabilities",
            "vulnerability_count",
            "fix_availability",
            "fixable_vulnerability_count",
            "unfixable_vulnerability_count",
            "vulnerable_versions",
            "vulnerability_scan_status",
        ):
            self.assertIn(col, reader.fieldnames or [])
        csv_rows = {row["service_name"]: row for row in reader}
        self.assertEqual(csv_rows["billing-api"]["has_vulnerabilities"], "Yes")
        self.assertEqual(csv_rows["billing-api"]["vulnerability_count"], "2")
        self.assertEqual(csv_rows["billing-api"]["fix_availability"], "Partial Fix")
        self.assertEqual(csv_rows["billing-api"]["fixable_vulnerability_count"], "1")
        self.assertEqual(csv_rows["billing-api"]["unfixable_vulnerability_count"], "1")
        self.assertEqual(csv_rows["billing-api"]["vulnerable_versions"], "billing-api-00012-abc")
        self.assertEqual(csv_rows["healthy-api"]["has_vulnerabilities"], "No")
        self.assertEqual(csv_rows["healthy-api"]["vulnerability_count"], "0")
        self.assertEqual(csv_rows["healthy-api"]["fix_availability"], "")
        self.assertEqual(csv_rows["healthy-api"]["vulnerable_versions"], "")
        self.assertEqual(csv_rows["default"]["has_vulnerabilities"], "Yes")
        self.assertEqual(csv_rows["default"]["fix_availability"], "Fix Available")
        self.assertEqual(csv_rows["default"]["vulnerable_versions"], "v-old (python39)")
        self.assertEqual(csv_rows["flex-svc"]["fix_availability"], "No Fix")
        self.assertEqual(csv_rows["flex-svc"]["vulnerable_versions"], "v-flex (custom)")

        # Verify dashboard HTML includes vulnerability & fix columns, filter, endpoints, CSV headers, and sort icons
        html = (Path(__file__).resolve().parent.parent / "templates" / "index.html").read_text(
            encoding="utf-8"
        )
        for col in (
            "service_name",
            "platform",
            "location",
            "deployed_by",
            "has_vulnerabilities",
            "vulnerability_count",
            "fix_availability",
            "vulnerable_versions",
            "last_access_timestamp",
            "latest_request",
        ):
            self.assertIn(f'data-sort-col="{col}"', html)
        self.assertIn('id="fixSelect"', html)
        self.assertIn("/api/v1/services/check-vulnerabilities", html)
        self.assertIn("sort-up", html)
        self.assertIn("sort-down", html)
        self.assertIn('"has_vulnerabilities"', html)
        self.assertIn('"vulnerability_count"', html)
        self.assertIn('"fix_availability"', html)
        self.assertIn('"fixable_vulnerability_count"', html)
        self.assertIn('"unfixable_vulnerability_count"', html)
        self.assertIn('"vulnerable_versions"', html)
        self.assertIn("External Image", html)

    def test_fix_availability_parsing_and_classification(self):
        occurrences = [
            {
                "noteName": "projects/goog-vulnz/notes/CVE-2026-0001",
                "vulnerability": {
                    "effectiveSeverity": "HIGH",
                    "packageIssue": [
                        {
                            "affectedPackage": "openssl",
                            "affectedVersion": {"fullName": "3.0.1"},
                            "fixedVersion": {"name": "3.0.2", "revision": "r0", "kind": "NORMAL"},
                            "fixAvailable": True,
                        }
                    ],
                },
            },
            {
                "noteName": "projects/goog-vulnz/notes/CVE-2026-0002",
                "vulnerability": {
                    "effectiveSeverity": "MEDIUM",
                    "packageIssue": [
                        {
                            "affectedPackage": "libfoo",
                            "affectedVersion": {"fullName": "1.0.0"},
                            "fixedVersion": {"kind": "MAXIMUM"},
                        }
                    ],
                },
            },
            {
                "noteName": "projects/goog-vulnz/notes/CVE-2026-0003",
                "vulnerability": {
                    "effectiveSeverity": "LOW",
                    "packageIssue": [
                        {
                            "affectedPackage": "libbar",
                            "affectedVersion": {"fullName": "2.1.0"},
                            "fixedVersion": {"fullName": "2.1.1"},
                            "fixAvailable": False,
                        }
                    ],
                },
            },
            {
                "noteName": "projects/goog-vulnz/notes/CVE-2026-0004",
                "vulnerability": {
                    "effectiveSeverity": "HIGH",
                    "packageIssue": [
                        {
                            "affectedPackage": "libbaz",
                            "affectedVersion": {"fullName": "4.0.0"},
                            "fixAvailable": True,
                        }
                    ],
                },
            },
        ]
        parsed = {f.id: f for f in parse_container_analysis_occurrences(occurrences, "rev-1")}
        self.assertTrue(parsed["CVE-2026-0001"].fix_available)
        self.assertEqual(parsed["CVE-2026-0001"].fixed_version, "3.0.2-r0")
        self.assertFalse(parsed["CVE-2026-0002"].fix_available)
        self.assertIsNone(parsed["CVE-2026-0002"].fixed_version)
        self.assertFalse(parsed["CVE-2026-0003"].fix_available)
        self.assertIsNone(parsed["CVE-2026-0003"].fixed_version)
        self.assertTrue(parsed["CVE-2026-0004"].fix_available)
        self.assertEqual(parsed["CVE-2026-0004"].fixed_version, "Fix available")

        f_yes = VulnerabilityFinding(id="A", severity="HIGH", service_version="v1", fix_available=True)
        f_no = VulnerabilityFinding(id="B", severity="LOW", service_version="v1", fix_available=False)
        self.assertEqual(compute_fix_availability([f_yes], has_vulnerabilities=True), (1, 0, "all"))
        self.assertEqual(compute_fix_availability([f_yes, f_no], has_vulnerabilities=True), (1, 1, "partial"))
        self.assertEqual(compute_fix_availability([f_no], has_vulnerabilities=True), (0, 1, "none"))
        self.assertEqual(compute_fix_availability([], has_vulnerabilities=False), (0, 0, None))
        self.assertEqual(compute_fix_availability([], has_vulnerabilities=None), (None, None, None))

    def test_fast_discovery_defers_scans_and_batch_endpoint_resolves_them(self):
        img_tag = "us-central1-docker.pkg.dev/demo-proj/apps/api:latest"
        img_digest = "us-central1-docker.pkg.dev/demo-proj/apps/api@sha256:abcd1234"
        rev_path = "projects/demo-proj/locations/us-central1/services/api/revisions/api-00002"

        run_client = _FakeRunClient(
            by_parent={
                "projects/demo-proj/locations/-": [
                    SimpleNamespace(
                        name="projects/demo-proj/locations/us-central1/services/api",
                        uri="https://api.run.app",
                        update_time=datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc),
                        last_modifier="dev@example.com",
                        latest_ready_revision=rev_path,
                        traffic_statuses=[],
                        template=SimpleNamespace(containers=[SimpleNamespace(image=img_tag)]),
                    )
                ]
            }
        )
        run_revisions_client = _FakeRunRevisionsClient(
            by_name={rev_path: SimpleNamespace(containers=[SimpleNamespace(image=img_digest)])}
        )
        ae_services_client = _FakeAppEngineServicesClient(
            services=[
                SimpleNamespace(
                    id="web",
                    name="apps/demo-proj/services/web",
                    split=SimpleNamespace(allocations={"v-old": 1.0}),
                )
            ]
        )
        ae_versions_client = _FakeAppEngineVersionsClient(
            by_name={
                "apps/demo-proj/services/web/versions/v-old": SimpleNamespace(
                    id="v-old",
                    runtime="python39",
                    created_by="ae-deployer@example.com",
                    create_time=datetime(2025, 2, 1, 0, 0, 0, tzinfo=timezone.utc),
                )
            }
        )
        vuln_calls: list[str] = []

        def fake_vuln_fetcher(reg_proj: str, resource_url: str) -> list[dict]:
            vuln_calls.append(resource_url)
            if resource_url == f"https://{img_digest}":
                return [
                    {
                        "noteName": "projects/goog-vulnz/notes/CVE-2026-9999",
                        "vulnerability": {
                            "effectiveSeverity": "HIGH",
                            "packageIssue": [
                                {
                                    "affectedPackage": "openssl",
                                    "affectedVersion": {"fullName": "3.0.1"},
                                    "fixedVersion": {"fullName": "3.0.2"},
                                    "fixAvailable": True,
                                }
                            ],
                        },
                    }
                ]
            return []

        analyzer = GCPLogAccessAnalyzer(
            config=AppConfig(project_id="demo-proj"),
            run_client=run_client,
            run_revisions_client=run_revisions_client,
            appengine_services_client=ae_services_client,
            appengine_apps_client=_FakeAppEngineAppsClient(),
            appengine_versions_client=ae_versions_client,
            logging_client=_FakeLoggingClient(entries_by_service={}),
            vulnerability_fetcher=fake_vuln_fetcher,
            logging_min_interval_seconds=0.0,
            now_fn=lambda: datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc),
            sleep_fn=lambda _: None,
        )

        # Fast discovery skips get_revision, get_version, and Container Analysis.
        fast_payload = analyzer.discover_services(project_id="demo-proj", fast=True)
        self.assertEqual(run_revisions_client.calls, [])
        self.assertEqual(ae_versions_client.calls, [])
        self.assertEqual(vuln_calls, [])

        fast_by_name = {s["service_name"]: s for s in fast_payload["services"]}
        self.assertEqual(fast_by_name["api"]["vulnerability_scan_status"], "pending")
        self.assertEqual(fast_by_name["api"]["pending_revisions"], [rev_path])
        self.assertEqual(fast_by_name["api"]["template_images"], [img_tag])
        self.assertEqual(fast_by_name["web"]["vulnerability_scan_status"], "pending")
        self.assertEqual(fast_by_name["web"]["active_versions"], ["v-old"])
        self.assertIsNone(fast_by_name["web"]["deployed_by"])

        # Batch check resolves Cloud Run revisions + CVEs + fix availability.
        cr_batch = analyzer.check_services_vulnerabilities_batch(
            project_id="demo-proj",
            platform=Platform.CLOUD_RUN,
            services=[
                DiscoveredService(
                    platform=Platform.CLOUD_RUN,
                    service_name="api",
                    location="us-central1",
                    pending_revisions=tuple(fast_by_name["api"]["pending_revisions"]),
                    template_images=tuple(fast_by_name["api"]["template_images"]),
                )
            ],
        )
        self.assertEqual(run_revisions_client.calls, [rev_path])
        self.assertEqual(vuln_calls, [f"https://{img_digest}"])
        cr_svc = cr_batch["services"][0]
        self.assertTrue(cr_svc["has_vulnerabilities"])
        self.assertEqual(cr_svc["fix_availability"], "all")
        self.assertEqual(cr_svc["fixable_vulnerability_count"], 1)
        self.assertEqual(cr_svc["unfixable_vulnerability_count"], 0)
        self.assertTrue(cr_svc["vulnerabilities"][0]["fix_available"])

        # Batch check resolves App Engine deployed_by + EOS runtime fix availability.
        ae_batch = analyzer.check_services_vulnerabilities_batch(
            project_id="demo-proj",
            platform=Platform.APP_ENGINE,
            services=[
                DiscoveredService(
                    platform=Platform.APP_ENGINE,
                    service_name="web",
                    location="us-central",
                    active_versions=tuple(fast_by_name["web"]["active_versions"]),
                )
            ],
        )
        self.assertEqual(ae_versions_client.calls, ["apps/demo-proj/services/web/versions/v-old"])
        ae_svc = ae_batch["services"][0]
        self.assertEqual(ae_svc["deployed_by"], "ae-deployer@example.com")
        self.assertTrue(ae_svc["has_vulnerabilities"])
        self.assertEqual(ae_svc["fix_availability"], "all")
        self.assertEqual(ae_svc["fixable_vulnerability_count"], 1)

    def test_external_registry_images_do_not_emit_unactionable_warnings(self):
        """External / Google-managed registry images should be marked external_image
        without emitting misleading 'enable containeranalysis.googleapis.com' warnings."""
        img_own = "us-central1-docker.pkg.dev/demo-proj/apps/my-app@sha256:1111"
        img_google_managed = "us-docker.pkg.dev/cloudrun/container/hello"
        img_other_external = "us-central1-docker.pkg.dev/other-org-proj/apps/third-party@sha256:2222"

        run_client = _FakeRunClient(
            by_parent={
                "projects/demo-proj/locations/-": [
                    SimpleNamespace(
                        name="projects/demo-proj/locations/us-central1/services/own-svc",
                        uri="https://own-svc.run.app",
                        update_time=None,
                        latest_ready_revision="projects/demo-proj/locations/us-central1/services/own-svc/revisions/own-svc-00001",
                        traffic=[],
                        template=SimpleNamespace(containers=[SimpleNamespace(image=img_own)]),
                    ),
                    SimpleNamespace(
                        name="projects/demo-proj/locations/us-central1/services/hello-svc",
                        uri="https://hello-svc.run.app",
                        update_time=None,
                        latest_ready_revision="projects/demo-proj/locations/us-central1/services/hello-svc/revisions/hello-svc-00001",
                        traffic=[],
                        template=SimpleNamespace(containers=[SimpleNamespace(image=img_google_managed)]),
                    ),
                    SimpleNamespace(
                        name="projects/demo-proj/locations/us-central1/services/ext-svc",
                        uri="https://ext-svc.run.app",
                        update_time=None,
                        latest_ready_revision="projects/demo-proj/locations/us-central1/services/ext-svc/revisions/ext-svc-00001",
                        traffic=[],
                        template=SimpleNamespace(containers=[SimpleNamespace(image=img_other_external)]),
                    ),
                ]
            }
        )

        queried_projects: list[str] = []

        def fake_query(registry_project: str, resource_url: str):
            queried_projects.append(registry_project)
            if registry_project == "demo-proj":
                return [], None
            return (
                None,
                f"Container Analysis API unavailable for project '{registry_project}' "
                "(enable containeranalysis.googleapis.com and grant "
                "roles/containeranalysis.occurrences.viewer).",
            )

        analyzer = GCPLogAccessAnalyzer(
            config=AppConfig(project_id="demo-proj"),
            run_client=run_client,
            appengine_services_client=_FakeAppEngineServicesClient(services=[]),
            appengine_apps_client=_FakeAppEngineAppsClient(),
            logging_client=_FakeLoggingClient(entries_by_service={}),
            logging_min_interval_seconds=0.0,
            now_fn=lambda: datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc),
            sleep_fn=lambda _: None,
        )
        analyzer._query_container_analysis_occurrences = fake_query

        report = analyzer.get_services_last_access(project_id="demo-proj", platforms=[Platform.CLOUD_RUN])

        # Known Google-managed registry ('cloudrun') skipped without even querying;
        # other external registry ('other-org-proj') probed once and suppressed cleanly.
        self.assertNotIn("cloudrun", queried_projects)
        self.assertIn("demo-proj", queried_projects)
        self.assertIn("other-org-proj", queried_projects)
        self.assertEqual(report.warnings, [])

        by_name = {s.service_name: s for s in report.services}
        self.assertEqual(by_name["own-svc"].vulnerability_scan_status, "scanned")
        self.assertFalse(by_name["own-svc"].has_vulnerabilities)
        self.assertEqual(by_name["hello-svc"].vulnerability_scan_status, "external_image")
        self.assertIsNone(by_name["hello-svc"].has_vulnerabilities)
        self.assertEqual(by_name["ext-svc"].vulnerability_scan_status, "external_image")
        self.assertIsNone(by_name["ext-svc"].has_vulnerabilities)

        csv_rows = {row["service_name"]: row for row in csv.DictReader(io.StringIO(render_report_csv(report)))}
        self.assertEqual(csv_rows["hello-svc"]["has_vulnerabilities"], "External Image")
        self.assertEqual(csv_rows["hello-svc"]["vulnerability_scan_status"], "external_image")
        self.assertEqual(csv_rows["ext-svc"]["has_vulnerabilities"], "External Image")

        # Conversely, if the TARGET project itself returns 403, the warning MUST still be emitted.
        def fake_query_target_forbidden(registry_project: str, resource_url: str):
            return (
                None,
                f"Container Analysis API unavailable for project '{registry_project}' "
                "(enable containeranalysis.googleapis.com and grant "
                "roles/containeranalysis.occurrences.viewer).",
            )

        analyzer._query_container_analysis_occurrences = fake_query_target_forbidden
        report_forbidden = analyzer.get_services_last_access(project_id="demo-proj", platforms=[Platform.CLOUD_RUN])
        self.assertEqual(len(report_forbidden.warnings), 1)
        self.assertIn("demo-proj", report_forbidden.warnings[0])
        by_name_f = {s.service_name: s for s in report_forbidden.services}
        self.assertEqual(by_name_f["own-svc"].vulnerability_scan_status, "unavailable")

    def test_stream_services_last_access_emits_incremental_events(self):
        run_client = _FakeRunClient(
            by_parent={
                "projects/demo-proj/locations/-": [
                    SimpleNamespace(
                        name="projects/demo-proj/locations/us-central1/services/svc-fast",
                        uri="https://svc-fast.run.app",
                        update_time=None,
                    ),
                    SimpleNamespace(
                        name="projects/demo-proj/locations/us-central1/services/svc-idle",
                        uri="https://svc-idle.run.app",
                        update_time=None,
                    ),
                ]
            }
        )
        logging_client = _FakeLoggingClient(
            entries_by_service={
                "svc-fast": [
                    SimpleNamespace(
                        timestamp=datetime(2026, 12, 8, 17, 0, 0, tzinfo=timezone.utc),
                        log_name="projects/demo-proj/logs/run.googleapis.com%2Frequests",
                        severity="INFO",
                        http_request={"requestMethod": "GET", "status": 200},
                        payload=None,
                        resource=SimpleNamespace(
                            labels={"service_name": "svc-fast", "location": "us-central1"}
                        ),
                    )
                ]
            }
        )

        analyzer = GCPLogAccessAnalyzer(
            config=AppConfig(project_id="demo-proj"),
            run_client=run_client,
            appengine_services_client=_FakeAppEngineServicesClient(services=[]),
            appengine_apps_client=_FakeAppEngineAppsClient(),
            logging_client=logging_client,
            logging_min_interval_seconds=0.0,
            now_fn=lambda: self.fixed_now,
            sleep_fn=lambda _: None,
        )

        events: list[tuple[str, dict]] = []
        report = analyzer.stream_services_last_access(
            project_id="demo-proj",
            platforms=[Platform.CLOUD_RUN],
            emit=lambda name, payload: events.append((name, payload)),
        )

        event_names = [name for name, _ in events]
        self.assertEqual(event_names[0], "started")
        self.assertIn("services_discovered", event_names)
        self.assertIn("service_updated", event_names)
        self.assertEqual(event_names[-1], "complete")

        # Discovered services arrive as status="pending" before logs are checked
        discovered_evts = [p for n, p in events if n == "services_discovered"]
        self.assertEqual(len(discovered_evts[0]["services"]), 2)
        self.assertTrue(all(s["status"] == "pending" for s in discovered_evts[0]["services"]))

        # Incremental updates emit svc-fast (resolved) and svc-idle (confirmed no access)
        updated_services = [
            svc
            for name, payload in events
            if name == "service_updated"
            for svc in payload["services"]
        ]
        by_name = {s["service_name"]: s for s in updated_services}
        self.assertEqual(by_name["svc-fast"]["last_access_date"], "2026-12-08")
        self.assertEqual(by_name["svc-fast"]["status"], "checked")
        self.assertIsNone(by_name["svc-idle"]["last_access_date"])
        self.assertEqual(by_name["svc-idle"]["status"], "checked")
        self.assertEqual(report.summary.total_services, 2)

    def test_batched_exclusion_sweep_handles_noisy_service_and_multi_region(self):
        # Noisy service fills page 1 (page_size=2); Round 2 excludes it and immediately
        # resolves the quieter service and multi-region same-name service!
        run_client = _FakeRunClient(
            by_parent={
                "projects/demo-proj/locations/-": [
                    SimpleNamespace(
                        name="projects/demo-proj/locations/us-central1/services/noisy-api",
                        uri="https://noisy-uc.a.run.app",
                        update_time=None,
                    ),
                    SimpleNamespace(
                        name="projects/demo-proj/locations/us-central1/services/quiet-api",
                        uri="https://quiet-uc.a.run.app",
                        update_time=None,
                    ),
                    SimpleNamespace(
                        name="projects/demo-proj/locations/europe-west1/services/quiet-api",
                        uri="https://quiet-ew.a.run.app",
                        update_time=None,
                    ),
                ]
            }
        )
        logging_client = _FakeLoggingClient(
            entries_by_service={
                "noisy-api": [
                    SimpleNamespace(
                        timestamp=datetime(2026, 12, 8, 17, 59, 0, tzinfo=timezone.utc),
                        log_name="projects/demo-proj/logs/run.googleapis.com%2Frequests",
                        severity="INFO",
                        http_request={"requestMethod": "GET", "status": 200},
                        payload=None,
                        resource=SimpleNamespace(
                            labels={"service_name": "noisy-api", "location": "us-central1"}
                        ),
                    ),
                    SimpleNamespace(
                        timestamp=datetime(2026, 12, 8, 17, 58, 0, tzinfo=timezone.utc),
                        log_name="projects/demo-proj/logs/run.googleapis.com%2Frequests",
                        severity="INFO",
                        http_request={"requestMethod": "GET", "status": 200},
                        payload=None,
                        resource=SimpleNamespace(
                            labels={"service_name": "noisy-api", "location": "us-central1"}
                        ),
                    ),
                ],
                "quiet-api": [
                    SimpleNamespace(
                        timestamp=datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc),
                        log_name="projects/demo-proj/logs/run.googleapis.com%2Frequests",
                        severity="INFO",
                        http_request={"requestMethod": "POST", "status": 201},
                        payload=None,
                        resource=SimpleNamespace(
                            labels={"service_name": "quiet-api", "location": "us-central1"}
                        ),
                    ),
                    SimpleNamespace(
                        timestamp=datetime(2026, 11, 20, 8, 0, 0, tzinfo=timezone.utc),
                        log_name="projects/demo-proj/logs/run.googleapis.com%2Frequests",
                        severity="INFO",
                        http_request={"requestMethod": "GET", "status": 200},
                        payload=None,
                        resource=SimpleNamespace(
                            labels={"service_name": "quiet-api", "location": "europe-west1"}
                        ),
                    ),
                ],
            }
        )

        analyzer = GCPLogAccessAnalyzer(
            config=AppConfig(project_id="demo-proj"),
            run_client=run_client,
            appengine_services_client=_FakeAppEngineServicesClient(services=[]),
            appengine_apps_client=_FakeAppEngineAppsClient(),
            logging_client=logging_client,
            logging_page_size=2,
            logging_min_interval_seconds=0.0,
            now_fn=lambda: self.fixed_now,
            sleep_fn=lambda _: None,
        )

        report = analyzer.get_services_last_access(
            project_id="demo-proj",
            platforms=[Platform.CLOUD_RUN],
        )

        # Round 1 saw only noisy-api (2 entries); Round 2 excluded noisy-api and resolved both quiet-api regions!
        self.assertEqual(len(logging_client.seen_filters), 2)
        self.assertIn('service_name="noisy-api"', logging_client.seen_filters[0])
        self.assertNotIn('service_name="noisy-api"', logging_client.seen_filters[1])

        by_loc_name = {(s.location, s.service_name): s for s in report.services}
        self.assertEqual(by_loc_name[("us-central1", "noisy-api")].last_access_date, "2026-12-08")
        self.assertEqual(by_loc_name[("us-central1", "quiet-api")].last_access_date, "2026-12-01")
        self.assertEqual(by_loc_name[("europe-west1", "quiet-api")].last_access_date, "2026-11-20")

    def test_build_batch_log_filter_groups_by_location(self):
        cutoff = datetime(2026, 11, 8, 12, 0, 0, tzinfo=timezone.utc)
        cr_filter = build_batch_log_filter(
            "demo-proj",
            Platform.CLOUD_RUN,
            [
                DiscoveredService(Platform.CLOUD_RUN, "svc-a", "us-central1"),
                DiscoveredService(Platform.CLOUD_RUN, "svc-b", "us-central1"),
                DiscoveredService(Platform.CLOUD_RUN, "svc-c", "europe-west1"),
            ],
            cutoff,
        )
        self.assertIn('resource.labels.location="us-central1"', cr_filter)
        self.assertIn('resource.labels.service_name="svc-a" OR resource.labels.service_name="svc-b"', cr_filter)
        self.assertIn('resource.labels.location="europe-west1"', cr_filter)

        ae_filter = build_batch_log_filter(
            "demo-proj",
            Platform.APP_ENGINE,
            [
                DiscoveredService(Platform.APP_ENGINE, "default"),
                DiscoveredService(Platform.APP_ENGINE, "worker"),
            ],
            cutoff,
        )
        self.assertIn('resource.type="gae_app"', ae_filter)
        self.assertIn('(resource.labels.module_id="default" OR resource.labels.module_id="worker")', ae_filter)


class ConfigLoaderTests(unittest.TestCase):
    def test_load_config_from_json_and_resolve_relative_credentials(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            cred_file = tmp_path / "keys" / "sa.json"
            cred_file.parent.mkdir(parents=True, exist_ok=True)
            cred_file.write_text("{}", encoding="utf-8")

            cfg_file = tmp_path / "config.json"
            cfg_file.write_text(
                json.dumps(
                    {
                        "google_application_credentials": "keys/sa.json",
                        "project_id": "pitchhubsmes",
                        "cloud_run_regions": ["us-central1", "asia-south1"],
                        "default_lookback_days": 45,
                        "log_fetch_max_concurrency": 3,
                        "log_level": "debug",
                    }
                ),
                encoding="utf-8",
            )

            cfg = load_config(cfg_file)
            self.assertEqual(cfg.project_id, "pitchhubsmes")
            self.assertEqual(cfg.google_application_credentials, str(cred_file.resolve()))
            self.assertEqual(cfg.cloud_run_regions, ["us-central1", "asia-south1"])
            self.assertEqual(cfg.default_lookback_days, 45)
            self.assertEqual(cfg.log_fetch_max_concurrency, 3)
            self.assertEqual(cfg.log_level, "DEBUG")
            self.assertEqual(resolve_project_id(config=cfg), "pitchhubsmes")

    def test_missing_explicit_config_or_invalid_json_raises(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_cfg = Path(tmpdir) / "does-not-exist.json"
            with self.assertRaises(ConfigLoadError):
                load_config(missing_cfg)

            bad_cfg = Path(tmpdir) / "bad.json"
            bad_cfg.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ConfigLoadError):
                load_config(bad_cfg)

    def test_missing_credentials_file_raises_authentication_error(self):
        with self.assertRaises(AuthenticationError):
            load_gcp_credentials("/nonexistent/path/to/service-account.json")

    def test_analyzer_uses_project_id_and_regions_from_config(self):
        cfg = AppConfig(
            project_id="pitchhubsmes",
            google_application_credentials=None,
            cloud_run_regions=["us-central1"],
        )
        run_client = _FakeRunClient(
            by_parent={
                "projects/pitchhubsmes/locations/us-central1": [
                    SimpleNamespace(
                        name="projects/pitchhubsmes/locations/us-central1/services/api",
                        uri="https://api-uc.a.run.app",
                        update_time=None,
                    )
                ]
            }
        )
        analyzer = GCPLogAccessAnalyzer(
            config=cfg,
            run_client=run_client,
            appengine_services_client=_FakeAppEngineServicesClient(services=[]),
            appengine_apps_client=_FakeAppEngineAppsClient(),
            logging_client=_FakeLoggingClient(entries_by_service={}),
            now_fn=lambda: datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc),
            sleep_fn=lambda _: None,
        )

        # No project_id or regions passed directly — both should come from AppConfig
        report = analyzer.get_services_last_access()
        self.assertEqual(report.project_id, "pitchhubsmes")
        self.assertEqual(run_client.calls, ["projects/pitchhubsmes/locations/us-central1"])
        self.assertEqual(report.summary.total_services, 1)

    def test_gitignore_includes_config_json(self):
        gitignore = (Path(__file__).resolve().parent.parent / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("config.json", gitignore.splitlines())

    def test_config_env_fallback_when_fields_blank(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_file = Path(tmpdir) / "config.json"
            cfg_file.write_text(
                json.dumps({"google_application_credentials": "", "project_id": ""}),
                encoding="utf-8",
            )
            with mock.patch.dict(
                os.environ,
                {"GOOGLE_CLOUD_PROJECT": "env-fallback-proj"},
                clear=False,
            ):
                cfg = load_config(cfg_file)
                self.assertEqual(cfg.project_id, "env-fallback-proj")
                self.assertIsNone(cfg.google_application_credentials)


if __name__ == "__main__":
    unittest.main()
