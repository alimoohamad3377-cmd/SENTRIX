"""Phase 6 service/controller checks using isolated SQLite databases."""

from __future__ import annotations

import time
import tkinter
import threading
from pathlib import Path
import shutil

import pytest

from config.settings import load_settings
from gui.controllers import DashboardController
from services.system_snapshot_service import SystemSnapshotService


def _controller(scratch):
    settings = _scratch_settings(scratch, "data/gui-test.db")
    return DashboardController(settings)


def _scratch_settings(scratch: Path, database: str):
    config = scratch / "config"
    config.mkdir(exist_ok=True)
    project_config = Path(__file__).resolve().parents[1] / "config" / "detection_rules.json"
    shutil.copyfile(project_config, config / "detection_rules.json")
    return load_settings(
        project_root=scratch,
        environ={
            "OS_SENTINEL_DATABASE_PATH": database,
            "OS_SENTINEL_LOG_DIRECTORY": "logs",
            "OS_SENTINEL_EXPORT_DIRECTORY": "data/exports",
            "OS_SENTINEL_FAILED_LOGIN_WINDOW_MINUTES": "1",
        },
    )


def _shutdown(controller: DashboardController) -> None:
    controller.shutdown()
    deadline = time.monotonic() + 3
    while not controller.shutdown_complete and time.monotonic() < deadline:
        time.sleep(0.01)
    assert controller.shutdown_complete


def test_controller_persists_simulated_events_and_keeps_provenance(project_scratch):
    controller = _controller(project_scratch)
    try:
        empty = controller.overview()
        assert empty["total_events"] == 0
        assert empty["total_alerts"] == 0
        assert controller.start_simulation("normal_activity", 0.05)
        assert not controller.start_simulation("normal_activity", 0.05)
        deadline = time.monotonic() + 3
        overview = controller.overview()
        while overview["simulated_events"] == 0 and time.monotonic() < deadline:
            time.sleep(0.03)
            overview = controller.overview()
        assert overview["simulated_events"] > 0
        assert overview["real_events"] == 0
        assert controller.stop_simulation()
        deadline = time.monotonic() + 3
        while controller.simulation.is_running and time.monotonic() < deadline:
            time.sleep(0.01)
        rows = controller.list_events(source_type="SIMULATED", limit=10)
        assert rows
        assert all(row["source_mode"] == "SIMULATED" for row in rows)
    finally:
        _shutdown(controller)


def test_rule_and_dashboard_settings_validate_and_persist(project_scratch):
    controller = _controller(project_scratch)
    try:
        saved = controller.save_settings(
            monitoring_interval_seconds=3,
            failed_login_threshold=7,
            failed_login_window_seconds=90,
            theme_mode="Dark",
            retention_enabled=False,
            retention_days=60,
            default_source_mode="SIMULATED",
        )
        assert saved.failed_login_threshold == 7
        assert saved.failed_login_window_seconds == 90
        assert saved.monitoring_interval_seconds == 3
        rule = next(rule for rule in controller.list_rules() if rule["rule_id"] == "AUTH_FAILED_BURST")
        assert rule["parameters"]["threshold"] == 7
        with pytest.raises(ValueError):
            controller.save_settings(
                monitoring_interval_seconds=3,
                failed_login_threshold=1,
                failed_login_window_seconds=90,
                theme_mode="Dark",
                retention_enabled=False,
                retention_days=60,
                default_source_mode="SIMULATED",
            )
    finally:
        _shutdown(controller)


def test_detection_alert_and_acknowledgement_are_connected(project_scratch):
    controller = _controller(project_scratch)
    try:
        events = controller.simulation.generate_scenario(
            "repeated_failed_logins", seed=42
        )
        result = controller.pipeline.process_events(events)
        assert result.events_persisted == len(events)
        assert result.alerts
        alert = result.alerts[0]
        assert alert.source_type.value == "SIMULATED"
        alert_row = controller.list_alert_rows(status="NEW")[0]
        assert alert_row["rule_name"]
        assert alert_row["related_source"] == "simulation"
        persisted = controller.acknowledge_alert(alert.alert_id)
        assert persisted.status.value == "ACKNOWLEDGED"
        assert controller.list_alert_rows(status="ACKNOWLEDGED")[0]["alert_id"] == alert.alert_id
        details = controller.alert_details(alert.alert_id)
        assert details["events"]
        assert details["audit"]
        assert all(event["source_mode"] == "SIMULATED" for event in details["events"])
    finally:
        _shutdown(controller)


def test_system_snapshot_handles_missing_psutil_without_fake_zeroes(monkeypatch):
    def unavailable(_name):
        raise ImportError("optional dependency missing")

    monkeypatch.setattr("services.system_snapshot_service.importlib.import_module", unavailable)
    snapshot = SystemSnapshotService(system=None).collect()
    assert snapshot.status == "UNSUPPORTED"
    assert snapshot.cpu_percent is None
    assert snapshot.memory_percent is None


def test_gui_modules_import_without_opening_a_window():
    import gui.main_window  # noqa: F401
    from gui.pages import (  # noqa: F401
        AlertsCenterPage,
        AnalyticsReportsPage,
        DashboardPage,
        LiveMonitoringPage,
        SecurityEventsPage,
        SettingsPage,
        SimulationCenterPage,
        SystemMonitorPage,
        ThreatDetectionPage,
    )


def test_dashboard_constructs_and_navigation_buttons_work(project_scratch, monkeypatch):
    import customtkinter as ctk

    from gui import main_window

    settings = _scratch_settings(project_scratch, "data/navigation-test.db")
    errors = []
    visited = []
    original_mainloop = ctk.CTk.mainloop
    nav_names = (
        "Overview", "Live Monitoring", "Security Events", "Threat Detection",
        "Alerts Center", "System Monitor", "Simulation Center",
        "Analytics & Reports", "Settings",
    )

    def smoke_mainloop(root, *args, **kwargs):
        root.report_callback_exception = lambda _kind, error, _traceback: errors.append(error)

        def descendants(parent):
            for child in parent.winfo_children():
                yield child
                yield from descendants(child)

        def visit(index):
            if index == len(nav_names):
                root.after(500, close_cleanly)
                return
            name = nav_names[index]
            button = next(
                (
                    child
                    for child in descendants(root)
                    if isinstance(child, ctk.CTkButton)
                    and str(child.cget("text")).endswith(name)
                ),
                None,
            )
            if button is None:
                errors.append(AssertionError(f"Navigation button not found: {name}"))
                root.after(20, close_cleanly)
                return
            try:
                button.invoke()
                visited.append(name)
            except Exception as exc:  # surface command errors after Tk exits
                errors.append(exc)
            root.after(80, lambda: visit(index + 1))

        def close_cleanly():
            try:
                protocol_command = root.protocol("WM_DELETE_WINDOW")
                root.tk.call(protocol_command)
            except Exception as exc:
                errors.append(exc)
                root.destroy()

        root.after(100, lambda: visit(0))
        return original_mainloop(root, *args, **kwargs)

    monkeypatch.setattr(ctk.CTk, "mainloop", smoke_mainloop)
    try:
        main_window.run_main_window(settings)
    except tkinter.TclError as exc:
        pytest.skip(f"No desktop display is available for GUI smoke test: {exc}")
    assert visited == list(nav_names)
    assert not errors
    assert not any(
        worker.is_alive() and worker.name.startswith("OSSentinelGUIQuery")
        for worker in threading.enumerate()
    )
