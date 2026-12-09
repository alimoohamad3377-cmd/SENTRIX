"""Validated persistent dashboard, monitoring, retention, and theme settings."""

from __future__ import annotations

from dataclasses import dataclass
import json

from config.settings import Settings
from database.db_manager import DatabaseManager
from database.repositories import AuditRepository, RetentionService, SettingsRepository
from services.detection_config_service import DetectionConfigService


@dataclass(frozen=True, slots=True)
class DashboardSettings:
    monitoring_interval_seconds: int
    failed_login_threshold: int
    failed_login_window_seconds: int
    theme_mode: str
    retention_enabled: bool
    retention_days: int
    default_source_mode: str


class SettingsService:
    """Read and validate settings before persisting them to application_settings."""

    def __init__(
        self,
        database: DatabaseManager,
        base_settings: Settings,
        detection_config: DetectionConfigService,
    ) -> None:
        self.database = database
        self.base_settings = base_settings
        self.detection_config = detection_config
        self._settings = SettingsRepository(database)
        self._audit = AuditRepository(database)
        self._retention = RetentionService(database)

    def load(self) -> DashboardSettings:
        config = self.detection_config.current_configuration()
        rule = config["rules"]["AUTH_FAILED_BURST"]
        return DashboardSettings(
            monitoring_interval_seconds=self._int_setting(
                "monitoring.interval_seconds", self.base_settings.refresh_interval_seconds, 1, 3600
            ),
            failed_login_threshold=int(rule["threshold"]),
            failed_login_window_seconds=int(rule["window_seconds"]),
            theme_mode=self._theme(self._settings.get("theme.mode", self.base_settings.theme_mode)),
            retention_enabled=self._bool_setting("retention.enabled", False),
            retention_days=self._int_setting(
                "retention.days", self.base_settings.data_retention_days or 30, 1, 36500
            ),
            default_source_mode=self._source_mode(
                self._settings.get(
                    "source.default_mode",
                    "SIMULATED" if self.base_settings.simulation_mode_default else "REAL",
                )
            ),
        )

    def save(
        self,
        *,
        monitoring_interval_seconds: int,
        failed_login_threshold: int,
        failed_login_window_seconds: int,
        theme_mode: str,
        retention_enabled: bool,
        retention_days: int,
        default_source_mode: str,
    ) -> DashboardSettings:
        interval = _bounded_int(monitoring_interval_seconds, "monitoring interval", 1, 3600)
        threshold = _bounded_int(failed_login_threshold, "failed-login threshold", 2, 10000)
        window = _bounded_int(failed_login_window_seconds, "detection window", 1, 86400)
        days = _bounded_int(retention_days, "retention days", 1, 36500)
        if not isinstance(retention_enabled, bool):
            raise ValueError("retention enabled must be a boolean.")
        theme = self._theme(theme_mode)
        source_mode = self._source_mode(default_source_mode)

        configuration = self.detection_config.current_configuration()
        failed_rule = configuration["rules"]["AUTH_FAILED_BURST"]
        parameters = {
            "threshold": threshold,
            "window_seconds": window,
            "severity": failed_rule["severity"],
        }
        values = {
            "monitoring.interval_seconds": interval,
            "theme.mode": theme,
            "retention.enabled": retention_enabled,
            "retention.days": days,
            "source.default_mode": source_mode,
        }
        previous = self._settings.all()
        with self.database.connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self.detection_config.update_rule(
                "AUTH_FAILED_BURST",
                enabled=bool(failed_rule["enabled"]),
                parameters=parameters,
                connection=connection,
            )
            self._settings.set_many(values, connection=connection)
            self._audit.record(
                action="APPLICATION_SETTINGS_UPDATED",
                target_type="application_settings",
                target_id="dashboard",
                explanation="Validated dashboard settings were updated.",
                previous_state=json.dumps(
                    {key: previous.get(key) for key in values}, sort_keys=True
                ),
                new_state=json.dumps(values, sort_keys=True),
                details={"setting_keys": sorted(values)},
                connection=connection,
            )
        # Runtime state changes only after the complete database transaction commits.
        self.detection_config.reload_active()
        return self.load()

    def apply_retention_now(self) -> object:
        """Apply an explicitly enabled retention policy when called by the UI."""
        return self._retention.apply_configured_policy()

    def _bool_setting(self, key: str, default: bool) -> bool:
        value = self._settings.get(key, default)
        if not isinstance(value, bool):
            raise ValueError(f"Stored setting {key} must be boolean.")
        return value

    def _int_setting(self, key: str, default: int, minimum: int, maximum: int) -> int:
        return _bounded_int(self._settings.get(key, default), key, minimum, maximum)

    @staticmethod
    def _theme(value: object) -> str:
        if not isinstance(value, str) or value.casefold() not in {"dark", "light", "system"}:
            raise ValueError("theme must be Dark, Light, or System.")
        return value.title()

    @staticmethod
    def _source_mode(value: object) -> str:
        if not isinstance(value, str) or value.upper() not in {"REAL", "SIMULATED"}:
            raise ValueError("default source mode must be REAL or SIMULATED.")
        return value.upper()


def _bounded_int(value: object, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{field} must be an integer from {minimum} to {maximum}.")
    return value
