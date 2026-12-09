"""Application configuration loader.

Loads GCP credentials path, project ID, and runtime settings from `config.json`
(gitignored for local development), with automatic fallback to environment
variables when deployed to Cloud Run or App Engine.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_FILENAME = "config.json"
DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / DEFAULT_CONFIG_FILENAME


class ConfigLoadError(ValueError):
    """Raised when the configuration file exists but cannot be parsed or validated."""


@dataclass(frozen=True)
class AppConfig:
    project_id: str | None = None
    google_application_credentials: str | None = None
    cloud_run_regions: list[str] | None = None
    default_lookback_days: int = 30
    log_fetch_max_concurrency: int = 5
    log_level: str = "INFO"
    config_file: str | None = None


def _clean_optional_str(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ConfigLoadError(f"Config field '{field_name}' must be a string.")
    cleaned = value.strip()
    return cleaned or None


def _parse_int_setting(value: Any, default: int, field_name: str) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise ConfigLoadError(f"Config field '{field_name}' must be an integer.")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ConfigLoadError(
            f"Config field '{field_name}' must be an integer, got {value!r}."
        ) from exc


def _parse_regions_setting(value: Any) -> list[str] | None:
    if value is None or value == "" or value == []:
        return None
    if isinstance(value, str):
        items = [part.strip() for part in value.split(",") if part.strip()]
        return items or None
    if isinstance(value, list):
        items: list[str] = []
        for entry in value:
            if not isinstance(entry, str):
                raise ConfigLoadError("Config field 'cloud_run_regions' must contain only strings.")
            cleaned = entry.strip()
            if cleaned:
                items.append(cleaned)
        return items or None
    raise ConfigLoadError("Config field 'cloud_run_regions' must be a list of strings or comma-separated string.")


def _resolve_credentials_path(raw_path: str | None, base_dir: Path | None) -> str | None:
    if not raw_path:
        return None
    expanded = Path(os.path.expanduser(raw_path))
    if not expanded.is_absolute() and base_dir is not None:
        expanded = (base_dir / expanded).resolve()
    return str(expanded)


def load_config(config_path: str | Path | None = None) -> AppConfig:
    """Load application configuration from config.json with environment variable fallback."""
    explicit_env_path = os.getenv("APP_CONFIG_FILE")
    explicit_path = config_path if config_path is not None else explicit_env_path

    if explicit_path is not None:
        resolved_path = Path(os.path.expanduser(str(explicit_path)))
        if not resolved_path.is_file():
            raise ConfigLoadError(f"Configured config file not found: {resolved_path}")
    else:
        resolved_path = DEFAULT_CONFIG_PATH

    raw_data: dict[str, Any] = {}
    loaded_from: str | None = None
    base_dir: Path | None = None

    if resolved_path.is_file():
        try:
            parsed = json.loads(resolved_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ConfigLoadError(
                f"Invalid JSON in config file '{resolved_path}': {exc}"
            ) from exc
        if not isinstance(parsed, dict):
            raise ConfigLoadError(
                f"Config file '{resolved_path}' must contain a JSON object at top level."
            )
        raw_data = parsed
        loaded_from = str(resolved_path.resolve())
        base_dir = resolved_path.resolve().parent

    # 1. Project ID: config file -> standard GCP env vars
    file_project = _clean_optional_str(
        raw_data.get("project_id")
        if "project_id" in raw_data
        else raw_data.get("google_cloud_project"),
        "project_id",
    )
    env_project = _clean_optional_str(
        os.getenv("GOOGLE_CLOUD_PROJECT")
        or os.getenv("GCP_PROJECT")
        or os.getenv("GCLOUD_PROJECT"),
        "GOOGLE_CLOUD_PROJECT",
    )
    project_id = file_project or env_project

    # 2. Google Application Credentials: config file -> GOOGLE_APPLICATION_CREDENTIALS env var
    file_creds_raw = _clean_optional_str(
        raw_data.get("google_application_credentials")
        if "google_application_credentials" in raw_data
        else raw_data.get("credentials_file"),
        "google_application_credentials",
    )
    if file_creds_raw is not None:
        credentials_path = _resolve_credentials_path(file_creds_raw, base_dir)
    else:
        env_creds_raw = _clean_optional_str(
            os.getenv("GOOGLE_APPLICATION_CREDENTIALS"),
            "GOOGLE_APPLICATION_CREDENTIALS",
        )
        credentials_path = _resolve_credentials_path(env_creds_raw, None)

    # 3. Optional runtime tuning settings
    file_regions = _parse_regions_setting(raw_data.get("cloud_run_regions"))
    env_regions = _parse_regions_setting(os.getenv("CLOUD_RUN_REGIONS"))
    cloud_run_regions = file_regions if file_regions is not None else env_regions

    lookback_days = _parse_int_setting(
        raw_data.get("default_lookback_days")
        if raw_data.get("default_lookback_days") is not None
        else os.getenv("DEFAULT_LOOKBACK_DAYS"),
        default=30,
        field_name="default_lookback_days",
    )
    max_concurrency = _parse_int_setting(
        raw_data.get("log_fetch_max_concurrency")
        if raw_data.get("log_fetch_max_concurrency") is not None
        else os.getenv("LOG_FETCH_MAX_CONCURRENCY"),
        default=5,
        field_name="log_fetch_max_concurrency",
    )
    log_level = (
        _clean_optional_str(raw_data.get("log_level"), "log_level")
        or _clean_optional_str(os.getenv("LOG_LEVEL"), "LOG_LEVEL")
        or "INFO"
    ).upper()

    return AppConfig(
        project_id=project_id,
        google_application_credentials=credentials_path,
        cloud_run_regions=cloud_run_regions,
        default_lookback_days=lookback_days,
        log_fetch_max_concurrency=max_concurrency,
        log_level=log_level,
        config_file=loaded_from,
    )
