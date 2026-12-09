from __future__ import annotations

from datetime import timedelta
import logging
import shutil
import threading
import time
from pathlib import Path

import app
import pytest
from collectors.base_collector import BaseCollector, CollectorStatus
from collectors.windows_event_collector import WindowsEventCollector
from config.settings import load_settings
from core.event_schema import EventType, SourceType
from database.db_manager import DatabaseManager
from gui.controllers import DashboardController
from services.report_service import ReportService


def _settings(scratch: Path, *, database: str = "data/phase8.db"):
    config = scratch / "config"
    config.mkdir(exist_ok=True)
    source_rules = Path(__file__).resolve().parents[1] / "config" / "detection_rules.json"
    shutil.copyfile(source_rules, config / "detection_rules.json")
    return load_settings(
        project_root=scratch,
        environ={
            "OS_SENTINEL_DATABASE_PATH": database,
            "OS_SENTINEL_LOG_DIRECTORY": "logs",
            "OS_SENTINEL_EXPORT_DIRECTORY": "data/exports",
            "OS_SENTINEL_REFRESH_INTERVAL_SECONDS": "1",
            "OS_SENTINEL_FAILED_LOGIN_THRESHOLD": "5",
            "OS_SENTINEL_FAILED_LOGIN_WINDOW_MINUTES": "1",
        },
    )


def _wait_until(predicate, *, timeout: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return bool(predicate())


def _shutdown(controller: DashboardController, *, timeout: float = 5.0) -> None:
    controller.shutdown()
    assert _wait_until(lambda: controller.shutdown_complete, timeout=timeout), (
        controller.shutdown_error,
        controller.background_worker_names,
    )
    assert controller.background_worker_names == ()


class _QuietCollector(BaseCollector):
    def __init__(self) -> None:
        super().__init__("phase8_quiet", interval_seconds=0.1)

    def _collect(self):
        return ()


class _SlowStartCollector(_QuietCollector):
    def __init__(self, entered: threading.Event, release: threading.Event) -> None:
        super().__init__()
        self.name = "phase8_slow_start"
        self.entered = entered
        self.release = release

    def start(self) -> bool:
        self.entered.set()
        if not self.release.wait(3):
            raise TimeoutError("test start gate was not released")
        return super().start()


def test_phase8_app_startup_initializes_database(project_scratch, monkeypatch, capsys):
    settings = _settings(project_scratch, database="data/startup.db")
    monkeypatch.setattr(app, "load_settings", lambda: settings)
    monkeypatch.setattr(app, "setup_logging", lambda _settings: logging.getLogger("phase8-test"))

    assert app.main(["--check"]) == 0
    assert "startup check completed" in capsys.readouterr().out
    assert DatabaseManager(settings.database_path).integrity_check() == "ok"


def test_phase9_live_failed_login_simulation_creates_persisted_alert(project_scratch):
    config = project_scratch / "config"
    config.mkdir(exist_ok=True)
    source_rules = Path(__file__).resolve().parents[1] / "config" / "detection_rules.json"
    shutil.copyfile(source_rules, config / "detection_rules.json")
    settings = load_settings(
        project_root=project_scratch,
        environ={"OS_SENTINEL_DATABASE_PATH": "data/live-failure.db"},
    )
    controller = DashboardController(settings)
    try:
        assert controller.start_simulation("repeated_failed_logins", 0.03)
        assert _wait_until(lambda: controller.overview()["total_alerts"] > 0, timeout=4)
        alerts = controller.list_alert_rows(status="NEW")
        assert alerts
        alert = controller.alerts.get_alert(str(alerts[0]["alert_id"]))
        detail = controller.alert_details(alert.alert_id)
        assert alert.source_type == SourceType.SIMULATED
        assert len(detail["events"]) >= 5
        assert all(event["source_mode"] == SourceType.SIMULATED.value for event in detail["events"])
    finally:
        _shutdown(controller)


def test_phase9_application_entrypoint_initializes_and_opens_dashboard(
    project_scratch, monkeypatch
):
    settings = _settings(project_scratch, database="data/launch.db")
    opened = []
    monkeypatch.setattr(app, "load_settings", lambda: settings)
    monkeypatch.setattr(app, "setup_logging", lambda _settings: logging.getLogger("phase9-launch-test"))
    monkeypatch.setattr(app, "run_main_window", lambda selected: opened.append(selected))

    assert app.main([]) == 0
    assert opened == [settings]
    assert DatabaseManager(settings.database_path).integrity_check() == "ok"


def test_phase8_simulation_detection_alert_restart_and_audit(project_scratch):
    settings = _settings(project_scratch)
    first = DashboardController(settings)
    try:
        assert first.start_simulation("normal_activity", 0.02)
        assert _wait_until(lambda: bool(first.list_events(source_type="SIMULATED", limit=1)))
        assert first.stop_simulation()
        assert _wait_until(lambda: not first.simulation.worker_thread_alive)
        normal_events = first.list_events(source_type="SIMULATED", limit=20)
        assert normal_events
        assert all(row["event_type"] in {event.value for event in EventType} for row in normal_events)
        assert all(row["source_mode"] == SourceType.SIMULATED.value for row in normal_events)

        repeated_failures = first.simulation.generate_scenario(
            "repeated_failed_logins", seed=8128
        )
        result = first.pipeline.process_events(repeated_failures)
        assert result.events_persisted == len(repeated_failures)
        assert any(item.rule_id == "AUTH_FAILED_BURST" for item in result.detections)
        assert result.alerts
        alert = result.alerts[0]
        overview = first.overview()
        assert overview["total_alerts"] >= 1
        assert any(
            row["alert_id"] == alert.alert_id
            for row in first.list_alert_rows(status="NEW")
        )
        detail = first.alert_details(alert.alert_id)
        assert detail["events"]
        assert all(event["source_mode"] == SourceType.SIMULATED.value for event in detail["events"])
        assert first.acknowledge_alert(alert.alert_id).status.value == "ACKNOWLEDGED"
        summary = ReportService(first.database, settings.export_directory).generate_security_summary_report()
        assert summary["total_events"] >= len(repeated_failures)
        assert summary["total_alerts"] >= 1
        exported = ReportService(first.database, settings.export_directory).export_security_summary_json()
        assert exported.exists()
    finally:
        _shutdown(first)

    restarted = DashboardController(settings)
    try:
        persisted = restarted.alerts.get_alert(alert.alert_id)
        assert persisted.status.value == "ACKNOWLEDGED"
        assert restarted.resolve_alert(alert.alert_id, "Reviewed the simulated evidence.").status.value == "RESOLVED"
        audit = restarted.alerts.list_audit_records(alert.alert_id)
        assert [record["action"] for record in audit][-2:] == [
            "ALERT_ACKNOWLEDGED",
            "ALERT_RESOLVED",
        ]
    finally:
        _shutdown(restarted)


def test_phase8_unavailable_windows_collection_keeps_simulation_usable(project_scratch):
    unavailable = WindowsEventCollector(platform_name="linux", event_api=object())
    controller = DashboardController(_settings(project_scratch), collectors=[unavailable])
    try:
        assert controller.start_monitoring()
        assert _wait_until(
            lambda: any(
                row["name"] == "windows_security_log"
                and row["status"] == CollectorStatus.UNSUPPORTED.value
                for row in controller.collectors_status()
            )
        )
        event = controller.simulation.generate_single_event("normal_activity")
        assert event.source_type == SourceType.SIMULATED
        stored = controller.event_by_id(event.event_id)
        assert stored is not None
        assert stored["source_mode"] == SourceType.SIMULATED.value
        assert not controller.real_monitoring_active
    finally:
        _shutdown(controller)


def test_phase8_shutdown_waits_for_inflight_monitor_start(project_scratch):
    entered = threading.Event()
    release = threading.Event()
    collector = _SlowStartCollector(entered, release)
    controller = DashboardController(_settings(project_scratch), collectors=[collector])
    try:
        assert controller.start_monitoring()
        assert entered.wait(2)
        controller.shutdown()
        time.sleep(0.05)
        assert not controller.shutdown_complete
        release.set()
        assert _wait_until(lambda: controller.shutdown_complete)
        assert not collector.worker_thread_alive
        assert not controller.simulation.worker_thread_alive
        assert not controller.system_snapshot_collecting
        assert "system_snapshot" not in controller.background_worker_names
        assert controller.background_worker_names == ()
    finally:
        release.set()
        if not controller.shutdown_complete:
            _shutdown(controller)


def test_phase8_shutdown_does_not_report_success_while_collect_is_blocked(
    project_scratch, monkeypatch
):
    entered = threading.Event()
    release = threading.Event()

    class _BlockingCollector(BaseCollector):
        def __init__(self) -> None:
            super().__init__("phase8_blocking", interval_seconds=0.1)

        def _collect(self):
            entered.set()
            release.wait(4)
            return ()

    import gui.controllers as controllers_module

    monkeypatch.setattr(controllers_module, "_SHUTDOWN_WARNING_SECONDS", 0.05)
    collector = _BlockingCollector()
    controller = DashboardController(_settings(project_scratch), collectors=[collector])
    try:
        assert controller.start_monitoring()
        assert entered.wait(2)
        controller.shutdown()
        assert _wait_until(lambda: controller.shutdown_error is not None, timeout=2)
        assert not controller.shutdown_complete
        assert collector.worker_thread_alive
        release.set()
        assert _wait_until(lambda: controller.shutdown_complete, timeout=4)
        assert not collector.worker_thread_alive
        assert controller.background_worker_names == ()
    finally:
        release.set()
        if not controller.shutdown_complete:
            _shutdown(controller)


def test_phase8_close_stops_active_monitoring_and_simulation(project_scratch):
    collector = _QuietCollector()
    controller = DashboardController(_settings(project_scratch), collectors=[collector])
    try:
        assert controller.start_monitoring()
        assert controller.start_simulation("normal_activity", 0.03)
        assert _wait_until(
            lambda: collector.worker_thread_alive and controller.simulation.worker_thread_alive
        )
        controller.shutdown()
        assert _wait_until(lambda: controller.shutdown_complete)
        assert not collector.worker_thread_alive
        assert not controller.simulation.worker_thread_alive
        assert not controller.system_snapshot_collecting
        assert "system_snapshot" not in controller.background_worker_names
        assert controller.background_worker_names == ()
    finally:
        if not controller.shutdown_complete:
            _shutdown(controller)


def test_phase8_pipeline_rejects_unexpected_event_values(project_scratch):
    controller = DashboardController(_settings(project_scratch))
    try:
        with pytest.raises(TypeError, match="NormalizedEvent"):
            controller.pipeline.process_events(({"event_type": "LOGIN_FAILURE"},))
        assert controller.overview()["total_events"] == 0
    finally:
        _shutdown(controller)


def test_phase8_stop_simulation_waits_for_inflight_start(project_scratch, monkeypatch):
    controller = DashboardController(_settings(project_scratch))
    entered = threading.Event()
    release = threading.Event()
    original_start = controller.simulation.start

    def delayed_start(*args, **kwargs):
        entered.set()
        if not release.wait(3):
            raise TimeoutError("test start gate was not released")
        return original_start(*args, **kwargs)

    monkeypatch.setattr(controller.simulation, "start", delayed_start)
    try:
        assert controller.start_simulation("normal_activity", 0.02)
        assert entered.wait(2)
        assert controller.stop_simulation()
        release.set()
        assert _wait_until(lambda: not controller.simulation.worker_thread_alive)
        assert _wait_until(lambda: not controller._simulation_stopping)
        assert not controller.simulation.is_running
    finally:
        release.set()
        _shutdown(controller)


def test_phase9_default_simulator_matches_detection_window_and_fires_alert(project_scratch):
    config = project_scratch / "config"
    config.mkdir(exist_ok=True)
    source_rules = Path(__file__).resolve().parents[1] / "config" / "detection_rules.json"
    shutil.copyfile(source_rules, config / "detection_rules.json")
    settings = load_settings(
        project_root=project_scratch,
        environ={"OS_SENTINEL_DATABASE_PATH": "data/default-window.db"},
    )
    controller = DashboardController(settings)
    try:
        active_settings = controller.get_settings()
        assert active_settings.failed_login_threshold == 5
        assert active_settings.failed_login_window_seconds == 60
        assert controller.simulation.config.failed_login_window_seconds == 60

        events = controller.simulation.generate_scenario(
            "repeated_failed_logins", seed=42
        )
        assert max(event.timestamp for event in events) - min(
            event.timestamp for event in events
        ) <= timedelta(seconds=60)
        result = controller.pipeline.process_events(events)
        assert any(item.rule_id == "AUTH_FAILED_BURST" for item in result.detections)
        assert result.alerts
    finally:
        _shutdown(controller)
