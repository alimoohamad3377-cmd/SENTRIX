"""Smoke imports for the initial project package."""

from importlib import import_module


def test_application_and_project_modules_import() -> None:
    module_names = [
        "app",
        "config.settings",
        "core.event_schema",
        "core.exceptions",
        "collectors.base_collector",
        "collectors.simulation_collector",
        "collectors.windows_event_collector",
        "collectors.system_collector",
        "detection.detection_engine",
        "detection.models",
        "detection.rules",
        "detection.risk_assessment",
        "alerts.alert_manager",
        "database.db_manager",
        "database.repositories",
        "services.monitoring_service",
        "services.report_service",
        "gui.main_window",
        "utils.logger",
        "utils.validators",
    ]

    for module_name in module_names:
        assert import_module(module_name) is not None

