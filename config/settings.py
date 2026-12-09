"""Central, validated application settings and project-local path resolution."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from core.exceptions import ConfigurationError
from utils.validators import parse_bool, parse_positive_int, resolve_project_path

APP_NAME = "OS Sentinel"
APP_VERSION = "0.1.0"
PROJECT_ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True, slots=True)
class Settings:
    app_name: str
    app_version: str
    project_root: Path
    database_path: Path
    log_directory: Path
    export_directory: Path
    refresh_interval_seconds: int
    failed_login_threshold: int
    failed_login_window_minutes: int
    theme_mode: str
    color_theme: str
    simulation_mode_default: bool
    data_retention_days: int
    log_level: str
    log_max_bytes: int = 5 * 1024 * 1024
    log_backup_count: int = 3
    failed_login_threshold_override: int | None = None
    failed_login_window_minutes_override: int | None = None


def load_settings(
    project_root: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> Settings:
    """Load settings from defaults and OS_SENTINEL_* environment variables."""
    env = os.environ if environ is None else environ
    root = Path(project_root or PROJECT_ROOT).expanduser().resolve()

    def path_setting(key: str, default: str) -> Path:
        raw = env.get(key, default)
        return resolve_project_path(raw, root)

    def integer_setting(key: str, default: int) -> int:
        raw = env.get(key)
        return default if raw is None else parse_positive_int(raw, key)

    database_path = path_setting(
        "OS_SENTINEL_DATABASE_PATH", "data/os_sentinel.db"
    )
    log_directory = path_setting("OS_SENTINEL_LOG_DIRECTORY", "logs")
    export_directory = path_setting(
        "OS_SENTINEL_EXPORT_DIRECTORY", "data/exports"
    )

    retention_raw = env.get("OS_SENTINEL_DATA_RETENTION_DAYS")
    retention = 30 if retention_raw is None else parse_positive_int(
        retention_raw, "OS_SENTINEL_DATA_RETENTION_DAYS", allow_zero=True
    )
    simulation = parse_bool(
        env.get("OS_SENTINEL_SIMULATION_MODE_DEFAULT", "true"),
        "OS_SENTINEL_SIMULATION_MODE_DEFAULT",
    )
    theme_mode = env.get("OS_SENTINEL_THEME_MODE", "Dark").strip()
    color_theme = env.get("OS_SENTINEL_COLOR_THEME", "blue").strip()
    log_level = env.get("OS_SENTINEL_LOG_LEVEL", "INFO").strip().upper()
    threshold = integer_setting("OS_SENTINEL_FAILED_LOGIN_THRESHOLD", 5)
    if not 2 <= threshold <= 10000:
        raise ConfigurationError(
            "OS_SENTINEL_FAILED_LOGIN_THRESHOLD must be between 2 and 10000."
        )
    window_minutes = integer_setting("OS_SENTINEL_FAILED_LOGIN_WINDOW_MINUTES", 1)
    if not 1 <= window_minutes <= 1440:
        raise ConfigurationError(
            "OS_SENTINEL_FAILED_LOGIN_WINDOW_MINUTES must be between 1 and 1440."
        )

    if theme_mode.lower() not in {"system", "light", "dark"}:
        raise ConfigurationError("OS_SENTINEL_THEME_MODE must be System, Light, or Dark.")
    if color_theme.lower() not in {"blue", "green", "dark-blue"}:
        raise ConfigurationError(
            "OS_SENTINEL_COLOR_THEME must be blue, green, or dark-blue."
        )
    if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        raise ConfigurationError("OS_SENTINEL_LOG_LEVEL is not a supported log level.")

    return Settings(
        app_name=APP_NAME,
        app_version=APP_VERSION,
        project_root=root,
        database_path=database_path,
        log_directory=log_directory,
        export_directory=export_directory,
        refresh_interval_seconds=integer_setting(
            "OS_SENTINEL_REFRESH_INTERVAL_SECONDS", 5
        ),
        failed_login_threshold=threshold,
        failed_login_window_minutes=window_minutes,
        theme_mode=theme_mode.title(),
        color_theme=color_theme.lower(),
        simulation_mode_default=simulation,
        data_retention_days=retention,
        log_level=log_level,
        failed_login_threshold_override=(
            None if env.get("OS_SENTINEL_FAILED_LOGIN_THRESHOLD") is None
            else threshold
        ),
        failed_login_window_minutes_override=(
            None if env.get("OS_SENTINEL_FAILED_LOGIN_WINDOW_MINUTES") is None
            else window_minutes
        ),
    )

