"""Regression coverage for the SENTRIX Phase 1 stabilization changes."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

from alerts.alert_manager import AlertManager
from config.settings import load_settings
from core.event_schema import EventCategory, EventStatus, EventType, NormalizedEvent, SCHEMA_VERSION, SourceType
from core.exceptions import EventValidationError
from database.db_manager import DatabaseManager, SCHEMA_VERSION as DB_SCHEMA_VERSION, _migrate_0_to_1
from detection.detection_engine import DetectionEngine
from detection.rules import build_default_registry
from services.detection_config_service import DetectionConfigService
from services.event_processing_service import EventProcessingService
from services.settings_service import SettingsService


def _event(**overrides: object) -> NormalizedEvent:
    values: dict[str, object] = {
        "event_type": EventType.LOGIN_FAILURE,
        "category": EventCategory.AUTHENTICATION,
        "source": "dataset:phase1-test",
        "source_type": SourceType.DATASET,
        "timestamp": datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc),
        "description": "Failed login observation from an isolated test dataset.",
        "username": "test-user",
        "source_ip": "192.0.2.77",
        "status": EventStatus.FAILURE,
    }
    values.update(overrides)
    return NormalizedEvent(**values)  # type: ignore[arg-type]


def _services(scratch: Path, *, environ: dict[str, str] | None = None):
    database_path = scratch / "data" / "phase1.db"
    config_path = Path(__file__).resolve().parents[1] / "config" / "detection_rules.json"
    settings = load_settings(
        project_root=scratch,
        environ={"OS_SENTINEL_DATABASE_PATH": str(database_path), **(environ or {})},
    )
    database = DatabaseManager(database_path)
    database.initialize()
    engine = DetectionEngine(build_default_registry())
    detection_config = DetectionConfigService(
        database, engine, configuration_path=config_path, settings=settings
    )
    return settings, database, engine, detection_config


def test_v2_event_payload_adapts_to_v3_and_preserves_utc() -> None:
    old = {
        "event_id": "legacy-id",
        "schema_version": 2,
        "timestamp": "2026-01-01T15:00:00+03:00",
        "event_type": "LOGIN_FAILURE",
        "category": "authentication",
        "source": "windows_security_log",
        "source_type": "REAL",
        "description": "A legacy failed login event.",
    }
    event = NormalizedEvent.from_dict(old)
    assert event.schema_version == SCHEMA_VERSION == 3
    assert event.timestamp_utc == datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    assert NormalizedEvent.from_dict(event.to_dict()).to_dict() == event.to_dict()


def test_v3_dataset_network_metadata_is_validated_without_inventing_facts() -> None:
    event = _event(
        destination_ip="2001:db8::1",
        source_port=52311,
        destination_port=443,
        protocol="tcp",
        sensor_id="lab-sensor-1",
        correlation_id="fixture-group-1",
    )
    payload = event.to_dict()
    assert payload["source_type"] == "DATASET"
    assert payload["destination_ip"] == "2001:db8::1"
    assert payload["protocol"] == "TCP"
    assert payload["parent_process_id"] is None
    with pytest.raises(EventValidationError, match="1 to 65535"):
        _event(source_port=65536)
    with pytest.raises(EventValidationError, match="protocol"):
        _event(protocol="SCTP")


def test_legacy_and_canonical_provenance_must_agree() -> None:
    payload = _event(source="windows_security_log", source_type=SourceType.REAL).to_dict()
    payload["source_mode"] = "SIMULATED"
    with pytest.raises(EventValidationError, match="must agree"):
        NormalizedEvent.from_dict(payload)


def test_dataset_events_and_detection_alert_keep_dataset_provenance(project_scratch: Path) -> None:
    database = DatabaseManager(project_scratch / "data" / "dataset.db")
    pipeline = EventProcessingService(database)
    start = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    events = tuple(
        _event(
            event_id=f"dataset-event-{group}-{index}",
            timestamp=start + timedelta(seconds=index),
            username=f"test-user-{group}",
            source_ip=f"192.0.2.{77 + group}",
        )
        for group in range(2)
        for index in range(5)
    )
    result = pipeline.process_events(events)
    assert result.events_persisted == 10
    assert result.alerts
    alert = result.alerts[0]
    assert alert.source_type == SourceType.DATASET
    record = database.connection()
    with record as connection:
        event_row = connection.execute(
            "SELECT source_type, source_mode FROM events WHERE event_id = ?",
            (events[0].event_id,),
        ).fetchone()
        detection_row = connection.execute(
            "SELECT source_type, source_mode FROM detection_results WHERE result_id = ?",
            (alert.detection_id,),
        ).fetchone()
        alert_row = connection.execute(
            "SELECT source_type, source_mode FROM alerts WHERE alert_id = ?",
            (alert.alert_id,),
        ).fetchone()
    assert tuple(event_row) == ("DATASET", None)
    assert tuple(detection_row) == ("DATASET", None)
    assert tuple(alert_row) == ("DATASET", None)
    alert_manager = AlertManager(database)
    dataset_alerts = alert_manager.list_alerts(source_type="DATASET", limit=100)
    assert len(dataset_alerts) >= 2
    first_page = alert_manager.list_alerts(source_type="DATASET", limit=1, offset=0)
    second_page = alert_manager.list_alerts(source_type="DATASET", limit=1, offset=1)
    assert len(first_page) == len(second_page) == 1
    assert first_page[0].alert_id != second_page[0].alert_id
    with pytest.raises(ValueError, match="source_type"):
        AlertManager(database).list_alerts(source_type="UNKNOWN")


def test_v1_database_migration_preserves_rows_links_and_creates_backup(project_scratch: Path) -> None:
    path = project_scratch / "legacy.db"
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE schema_version (version INTEGER NOT NULL)")
    connection.execute("INSERT INTO schema_version VALUES (1)")
    _migrate_0_to_1(connection)
    timestamp = "2026-01-01T12:00:00.000000Z"
    connection.execute(
        """INSERT INTO events (
            event_id, schema_version, occurred_at_utc, observed_at_utc, source_mode,
            source_name, event_type, category, action, outcome, event_status, actor_ref,
            host_label, source_identifier, process_name, process_id, process_metadata_json,
            description, details_json, source_event_ref, created_at_utc
        ) VALUES ('legacy-event', 2, ?, ?, 'SIMULATED', 'simulation', 'LOGIN_FAILURE',
            'authentication', 'LOGIN_FAILURE', 'failure', 'FAILURE', 'legacy-user',
            'sim-host', '192.0.2.1', NULL, NULL, '{}', 'Legacy failure', '{}', NULL, ?)""",
        (timestamp, timestamp, timestamp),
    )
    connection.execute(
        """INSERT INTO detection_results (
            result_id, incident_id, rule_id, rule_name, rule_version, evaluated_at_utc,
            updated_at_utc, source_mode, matched, severity, confidence, explanation,
            recommended_action, source_names_json, evidence_json, related_event_count,
            created_at_utc
        ) VALUES ('legacy-detection', 'legacy-incident', 'AUTH_FAILED_BURST',
            'Repeated Failed Logins', 1, ?, NULL, 'SIMULATED', 1, 'MEDIUM', 'SUPPORTED',
            'Legacy evidence', 'Review the related records.', '["simulation"]', '{}', 1, ?)""",
        (timestamp, timestamp),
    )
    connection.execute(
        "INSERT INTO detection_result_events VALUES ('legacy-detection', 'legacy-event')"
    )
    connection.execute(
        """INSERT INTO alerts (
            alert_id, result_id, detection_id, rule_id, title, description, severity,
            confidence, source_mode, created_at_utc, updated_at_utc, status,
            recommended_action, acknowledged_at_utc, resolved_at_utc, resolution_note
        ) VALUES ('legacy-alert', 'legacy-detection', 'legacy-detection',
            'AUTH_FAILED_BURST', 'Repeated failures', 'Legacy evidence', 'MEDIUM',
            'SUPPORTED', 'SIMULATED', ?, NULL, 'NEW', 'Review the related records.', NULL, NULL, NULL)""",
        (timestamp,),
    )
    connection.execute("INSERT INTO alert_events VALUES ('legacy-alert', 'legacy-event')")
    connection.commit()
    connection.close()

    manager = DatabaseManager(path)
    manager.initialize()
    assert DB_SCHEMA_VERSION == 2
    with manager.connection() as migrated:
        assert migrated.execute("SELECT version FROM schema_version").fetchone()[0] == 2
        assert migrated.execute("SELECT event_id, source_type FROM events").fetchone()[:] == (
            "legacy-event", "SIMULATED"
        )
        assert migrated.execute("SELECT alert_id, source_type FROM alerts").fetchone()[:] == (
            "legacy-alert", "SIMULATED"
        )
        assert migrated.execute("PRAGMA foreign_key_check").fetchall() == []
        assert migrated.execute(
            "SELECT COUNT(*) FROM detection_result_events WHERE result_id = 'legacy-detection' AND event_id = 'legacy-event'"
        ).fetchone()[0] == 1
        assert migrated.execute(
            "SELECT COUNT(*) FROM alert_events WHERE alert_id = 'legacy-alert' AND event_id = 'legacy-event'"
        ).fetchone()[0] == 1
    backups = tuple(project_scratch.glob("legacy.db.pre-v2-*.bak"))
    assert len(backups) == 1
    backup = sqlite3.connect(backups[0])
    try:
        assert backup.execute("SELECT event_id FROM events").fetchone()[0] == "legacy-event"
        assert backup.execute("PRAGMA quick_check").fetchone()[0] == "ok"
    finally:
        backup.close()


def test_failed_migration_rolls_back_schema_changes(project_scratch: Path, monkeypatch) -> None:
    import database.db_manager as db_module

    path = project_scratch / "rollback.db"
    connection = sqlite3.connect(path)
    try:
        connection.execute("CREATE TABLE schema_version (version INTEGER NOT NULL)")
        connection.execute("INSERT INTO schema_version VALUES (1)")
        _migrate_0_to_1(connection)
        connection.commit()
    finally:
        connection.close()

    def fail(_connection) -> None:
        raise RuntimeError("injected migration failure")

    monkeypatch.setattr(db_module, "_migrate_1_to_2", fail)
    with pytest.raises(RuntimeError, match="injected"):
        DatabaseManager(path).initialize()
    connection = sqlite3.connect(path)
    try:
        assert connection.execute("SELECT version FROM schema_version").fetchone()[0] == 1
        assert "source_type" not in {
            row[1] for row in connection.execute("PRAGMA table_info(events)")
        }
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
    finally:
        connection.close()


def test_environment_rule_overrides_are_used_until_user_values_exist(project_scratch: Path) -> None:
    settings, _database, _engine, detection_config = _services(
        project_scratch,
        environ={
            "OS_SENTINEL_FAILED_LOGIN_THRESHOLD": "9",
            "OS_SENTINEL_FAILED_LOGIN_WINDOW_MINUTES": "3",
        },
    )
    active = detection_config.current_configuration()["rules"]["AUTH_FAILED_BURST"]
    assert active["threshold"] == 9
    assert active["window_seconds"] == 180
    assert settings.failed_login_window_minutes == 3
    detection_config.update_rule(
        "AUTH_FAILED_BURST",
        enabled=True,
        parameters={"threshold": 12, "window_seconds": 240, "severity": "MEDIUM"},
    )
    stored = detection_config.current_configuration()["rules"]["AUTH_FAILED_BURST"]
    assert stored["threshold"] == 12
    assert stored["window_seconds"] == 240


def test_detection_engine_uses_environment_threshold_and_window(project_scratch: Path) -> None:
    _settings, _database, engine, detection_config = _services(
        project_scratch,
        environ={
            "OS_SENTINEL_FAILED_LOGIN_THRESHOLD": "9",
            "OS_SENTINEL_FAILED_LOGIN_WINDOW_MINUTES": "3",
        },
    )
    now = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    eight = tuple(
        _event(
            event_id=f"env-failure-{index}",
            source="windows_security_log",
            source_type=SourceType.REAL,
            timestamp=now + timedelta(seconds=index * 10),
        )
        for index in range(8)
    )
    assert engine.evaluate(eight) == []
    ninth = _event(
        event_id="env-failure-8",
        source="windows_security_log",
        source_type=SourceType.REAL,
        timestamp=now + timedelta(seconds=80),
    )
    results = engine.evaluate((ninth,))
    burst = [result for result in results if result.rule_id == "AUTH_FAILED_BURST"]
    assert burst
    assert burst[0].evidence["threshold"] == 9
    assert burst[0].evidence["window_seconds"] == 180
    assert detection_config.current_configuration()["rules"]["AUTH_FAILED_BURST"]["threshold"] == 9


def test_settings_and_rule_changes_rollback_together_on_audit_failure(project_scratch: Path) -> None:
    settings, database, engine, detection_config = _services(project_scratch)
    service = SettingsService(database, settings, detection_config)
    before_rule = detection_config.current_configuration()["rules"]["AUTH_FAILED_BURST"]
    before_registry = engine.registry

    def fail_audit(**_kwargs: object) -> None:
        raise RuntimeError("injected audit failure")

    service._audit.record = fail_audit  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="injected"):
        service.save(
            monitoring_interval_seconds=7,
            failed_login_threshold=11,
            failed_login_window_seconds=120,
            theme_mode="Dark",
            retention_enabled=False,
            retention_days=45,
            default_source_mode="SIMULATED",
        )
    after_rule = detection_config.current_configuration()["rules"]["AUTH_FAILED_BURST"]
    assert after_rule == before_rule
    assert engine.registry is before_registry
    after_settings = service.load()
    assert after_settings.monitoring_interval_seconds == 5
    assert after_settings.default_source_mode == "SIMULATED"
    assert database.integrity_check() == "ok"


def test_scenario_alias_and_single_event_skip_marker() -> None:
    from collectors.simulation_collector import Scenario, SimulationCollector, normalize_scenario

    assert normalize_scenario("multiple_accounts") == Scenario.MULTIPLE_ACCOUNT_ATTEMPTS
    simulator = SimulationCollector()
    event = simulator.generate_single_event("repeated_failed_logins")
    assert event.event_type == EventType.LOGIN_FAILURE
    assert event.source_type == SourceType.SIMULATED
    assert event.metadata["simulation"] is True


def test_controller_does_not_collect_a_snapshot_until_requested(project_scratch: Path) -> None:
    from gui.controllers import DashboardController

    config = project_scratch / "config"
    config.mkdir()
    shutil.copyfile(
        Path(__file__).resolve().parents[1] / "config" / "detection_rules.json",
        config / "detection_rules.json",
    )
    settings = load_settings(
        project_root=project_scratch,
        environ={"OS_SENTINEL_DATABASE_PATH": "data/controller.db"},
    )

    class Snapshot:
        def __init__(self) -> None:
            self.calls = 0

        def collect(self):
            self.calls += 1
            return object()

    snapshot = Snapshot()
    controller = DashboardController(settings, system_snapshot_service=snapshot)  # type: ignore[arg-type]
    try:
        assert snapshot.calls == 0
        assert not controller.system_snapshot_collecting
        assert controller.collect_system_snapshot()
        deadline = time.monotonic() + 2
        while controller.system_snapshot_collecting and time.monotonic() < deadline:
            time.sleep(0.01)
        assert snapshot.calls == 1
        assert controller.system_snapshot() is not None
    finally:
        controller.shutdown()
        deadline = time.monotonic() + 2
        while not controller.shutdown_complete and time.monotonic() < deadline:
            time.sleep(0.01)
        assert controller.shutdown_complete


def test_single_simulation_request_reports_the_persisted_event(project_scratch: Path) -> None:
    from gui.controllers import DashboardController

    config = project_scratch / "config"
    config.mkdir()
    shutil.copyfile(
        Path(__file__).resolve().parents[1] / "config" / "detection_rules.json",
        config / "detection_rules.json",
    )
    settings = load_settings(
        project_root=project_scratch,
        environ={"OS_SENTINEL_DATABASE_PATH": "data/single-event.db"},
    )
    controller = DashboardController(settings)
    try:
        assert controller.generate_single_simulated_event("repeated_failed_logins")
        deadline = time.monotonic() + 2
        messages = ()
        while time.monotonic() < deadline:
            messages = controller.drain_messages()
            if messages:
                break
            time.sleep(0.01)
        assert messages
        assert any("LOGIN_FAILURE" in message.text and "SIMULATED" in message.text for message in messages)
        assert controller.list_events(source_type="SIMULATED", limit=10)
    finally:
        controller.shutdown()
        deadline = time.monotonic() + 2
        while not controller.shutdown_complete and time.monotonic() < deadline:
            time.sleep(0.01)
        assert controller.shutdown_complete


def test_security_core_imports_without_gui_or_api_packages(project_scratch: Path) -> None:
    script = r'''
import builtins
real_import = builtins.__import__
def guarded(name, *args, **kwargs):
    if name == "customtkinter" or name.startswith("customtkinter."):
        raise AssertionError("security core attempted to import CustomTkinter")
    if name == "fastapi" or name.startswith("fastapi."):
        raise AssertionError("security core attempted to import FastAPI")
    return real_import(name, *args, **kwargs)
builtins.__import__ = guarded
import core.event_schema
import collectors.base_collector
import collectors.simulation_collector
import detection.detection_engine
import alerts.alert_manager
import database.repositories
import services.event_processing_service
print("security core imported without GUI/API frameworks")
'''
    result = subprocess.run(
        [sys.executable, "-B", "-c", script],
        cwd=Path(__file__).resolve().parents[1],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "without GUI/API" in result.stdout

