"""Phase 5 tests for durable events, detections, alerts, audit, retention, and exports."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import csv
from dataclasses import replace
import json
from pathlib import Path
import sqlite3

import pytest

from alerts.alert_manager import AlertManager, AlertStatus
from core.event_schema import EventCategory, EventType, NormalizedEvent, SourceType
from core.exceptions import DatabaseError
from database.db_manager import DatabaseManager, SCHEMA_VERSION
from database.repositories import (
    DetectionRepository,
    EventRepository,
    RetentionService,
    RuleConfigRepository,
    SettingsRepository,
)
from detection.detection_engine import DetectionEngine
from detection.models import DetectionResult
from detection.risk_assessment import EvidenceStrength, Severity
from services.event_processing_service import EventProcessingService
from services.monitoring_service import MonitoringService
from services.report_service import ReportService

BASE = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def make_event(
    index: int,
    *,
    at: datetime | None = None,
    event_type: EventType = EventType.LOGIN_FAILURE,
    source_type: SourceType = SourceType.REAL,
    username: str | None = "alice",
    metadata: dict[str, object] | None = None,
    description: str | None = None,
) -> NormalizedEvent:
    category = (
        EventCategory.AUTHENTICATION
        if event_type in {EventType.LOGIN_FAILURE, EventType.LOGIN_SUCCESS, EventType.LOGOUT}
        else EventCategory.PROCESS
        if event_type in {EventType.PROCESS_START, EventType.PROCESS_STOP}
        else EventCategory.RESOURCE
        if event_type == EventType.RESOURCE_UPDATE
        else EventCategory.SYSTEM
    )
    return NormalizedEvent(
        event_id=f"event-{index}",
        event_type=event_type,
        category=category,
        source="simulation" if source_type == SourceType.SIMULATED else "windows_security_log",
        source_type=source_type,
        timestamp=at or (BASE + timedelta(seconds=index)),
        description=description or f"Normalized event {index}.",
        username=username,
        source_ip="203.0.113.10",
        process_name="sample.exe" if category == EventCategory.PROCESS else None,
        process_id=1000 + index if category == EventCategory.PROCESS else None,
        status="FAILURE" if event_type == EventType.LOGIN_FAILURE else None,
        metadata=metadata or {},
    )


def make_result(
    event_ids: tuple[str, ...],
    *,
    detection_id: str = "detection-1",
    incident_id: str = "incident-1",
    severity: Severity = Severity.MEDIUM,
    source_type: SourceType = SourceType.REAL,
    detected_at: datetime = BASE,
    explanation: str = "Repeated failed logins need review.",
) -> DetectionResult:
    return DetectionResult(
        detection_id=detection_id,
        incident_id=incident_id,
        rule_id="AUTH_FAILED_BURST",
        rule_name="Repeated failed logins",
        related_event_ids=event_ids,
        detected_at=detected_at,
        severity=severity,
        evidence_strength=EvidenceStrength.MEDIUM,
        source_type=source_type,
        source_names=("simulation",) if source_type == SourceType.SIMULATED else ("windows_security_log",),
        explanation=explanation,
        recommended_action="Review the referenced sign-in records with the account owner.",
        evidence={"event_count": len(event_ids), "threshold": 5, "window_seconds": 60},
    )


def initialized_database(root: Path, *, name: str = "phase5.db") -> DatabaseManager:
    database = DatabaseManager(root / "data" / name)
    database.initialize()
    return database


def test_migration_is_versioned_idempotent_and_preserves_existing_data(project_scratch: Path) -> None:
    database_path = project_scratch / "data" / "existing.db"
    database_path.parent.mkdir(parents=True)
    connection = sqlite3.connect(database_path)
    connection.execute("CREATE TABLE schema_version (version INTEGER NOT NULL)")
    connection.execute("INSERT INTO schema_version VALUES (0)")
    connection.execute("CREATE TABLE user_data (value TEXT NOT NULL)")
    connection.execute("INSERT INTO user_data VALUES ('keep me')")
    connection.commit()
    connection.close()

    database = DatabaseManager(database_path)
    database.initialize()
    database.initialize()
    with database.connection() as connection:
        assert connection.execute("SELECT version FROM schema_version").fetchone()[0] == SCHEMA_VERSION
        assert connection.execute("SELECT value FROM user_data").fetchone()[0] == "keep me"
        table_names = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        assert {
            "events", "detection_results", "detection_result_events", "alerts",
            "alert_events", "audit_entries", "application_settings", "rule_configs",
        } <= table_names
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert database.integrity_check() == "ok"


def test_event_repository_saves_provenance_and_filters_sensitive_metadata(project_scratch: Path) -> None:
    database = initialized_database(project_scratch)
    event = make_event(
        1,
        event_type=EventType.PROCESS_START,
        source_type=SourceType.SIMULATED,
        metadata={
            "scenario": "normal_activity",
            "source_record_id": "source-record-1",
            "executable_path": "C:/demo/sample.exe",
            "command_line": "private command content",
        },
    )

    assert EventRepository(database).save(event) is True
    row = EventRepository(database).get(event.event_id)
    assert row is not None
    assert row["source_mode"] == "SIMULATED"
    assert row["source_name"] == "simulation"
    assert row["source_identifier"] == "203.0.113.10"
    assert row["process_name"] == "sample.exe"
    assert row["process_id"] == 1001
    assert row["process_metadata"] == {"executable_path": "C:/demo/sample.exe"}
    assert row["metadata"] == {
        "executable_path": "C:/demo/sample.exe",
        "scenario": "normal_activity",
        "source_record_id": "source-record-1",
    }


def test_event_save_is_idempotent_and_rejects_conflicting_event_id(project_scratch: Path) -> None:
    database = initialized_database(project_scratch)
    repository = EventRepository(database)
    event = make_event(1, metadata={"source_record_id": "record-1"})
    assert repository.save(event) is True
    assert repository.save(event) is False
    assert repository.get(event.event_id)["event_status"] == "FAILURE"
    conflicting = NormalizedEvent(
        event_id=event.event_id,
        event_type=event.event_type,
        category=event.category,
        source=event.source,
        source_type=event.source_type,
        timestamp=event.timestamp,
        description="Different content with the same ID.",
        username=event.username,
        source_ip=event.source_ip,
        status=event.status,
    )
    with pytest.raises(DatabaseError, match="different normalized content"):
        repository.save(conflicting)
    assert len(repository.list_events()) == 1


def test_transactions_roll_back_and_close_on_error(project_scratch: Path) -> None:
    database = initialized_database(project_scratch)
    with pytest.raises(RuntimeError, match="abort transaction"):
        with database.connection() as connection:
            connection.execute(
                "INSERT INTO application_settings (setting_key, value_json, updated_at_utc) "
                "VALUES ('test.rollback', 'true', '2026-01-01T00:00:00.000000Z')"
            )
            raise RuntimeError("abort transaction")
    assert SettingsRepository(database).get("test.rollback") is None


def test_detection_and_alert_persist_and_deduplicate_by_incident_after_restart(project_scratch: Path) -> None:
    database = initialized_database(project_scratch)
    events = EventRepository(database)
    events.save(make_event(1))
    first_result = make_result(("event-1",))
    alerts = AlertManager(database, clock=lambda: BASE)
    first_alert = alerts.create_from_result(first_result)
    assert first_alert.status == AlertStatus.NEW

    # A restarted detection engine can assign a new result UUID for the same
    # deterministic incident; storage must still keep one result and one alert.
    escalated_result = make_result(
        ("event-1",),
        detection_id="new-engine-detection-id",
        incident_id=first_result.incident_id,
        severity=Severity.HIGH,
        detected_at=BASE + timedelta(minutes=1),
        explanation="The same incident now has stronger evidence.",
    )
    second_alert = alerts.create_from_result(escalated_result)
    assert second_alert.alert_id == first_alert.alert_id
    assert second_alert.detection_id == first_alert.detection_id
    assert second_alert.severity == Severity.HIGH
    assert len(alerts.list_alerts()) == 1

    detection = DetectionRepository(database).get(first_alert.detection_id)
    assert detection is not None
    assert detection["incident_id"] == first_result.incident_id
    assert detection["severity"] == "HIGH"
    assert detection["related_event_ids"] == ["event-1"]
    with database.connection() as connection:
        assert connection.execute("SELECT COUNT(*) FROM detection_results").fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1


def test_alert_filters_include_severity_status_date_range_and_search(project_scratch: Path) -> None:
    database = initialized_database(project_scratch)
    repository = EventRepository(database)
    manager = AlertManager(database, clock=lambda: BASE)
    for index, severity, rule in (
        (1, Severity.LOW, "low-review"),
        (2, Severity.HIGH, "high-review"),
        (3, Severity.HIGH, "different-rule"),
    ):
        repository.save(make_event(index))
        result = make_result(
            (f"event-{index}",), detection_id=f"detection-{index}",
            incident_id=f"incident-{index}", severity=severity,
            detected_at=BASE + timedelta(minutes=index), explanation=rule,
        )
        manager.create_from_result(result)
    second_alert = manager.list_alerts(search="high-review")[0]
    manager.acknowledge(second_alert.alert_id)

    assert len(manager.list_alerts(severity=Severity.HIGH)) == 2
    assert len(manager.list_alerts(status=AlertStatus.NEW)) == 2
    assert manager.list_alerts(status="ACKNOWLEDGED")[0].alert_id == second_alert.alert_id
    assert manager.list_alerts(search="different-rule")[0].rule_id == "AUTH_FAILED_BURST"
    assert len(manager.list_alerts(start=BASE, end=BASE + timedelta(seconds=1))) == 3
    with pytest.raises(ValueError, match="supported level"):
        manager.list_alerts(severity="URGENT")


def test_alert_transitions_are_audited_and_invalid_transitions_fail(project_scratch: Path) -> None:
    database = initialized_database(project_scratch)
    EventRepository(database).save(make_event(1))
    manager = AlertManager(database, clock=lambda: BASE)
    alert = manager.create_from_result(make_result(("event-1",)))

    acknowledged = manager.acknowledge(alert.alert_id)
    assert acknowledged.status == AlertStatus.ACKNOWLEDGED
    manager.acknowledge(alert.alert_id)  # idempotent: no duplicate state-change audit
    resolved = manager.resolve(alert.alert_id, "Reviewed the referenced records; activity was expected.")
    assert resolved.status == AlertStatus.RESOLVED
    assert resolved.resolution_note == "Reviewed the referenced records; activity was expected."
    with pytest.raises(ValueError, match="cannot transition"):
        manager.acknowledge(alert.alert_id)
    reopened = manager.reopen(alert.alert_id, "New evidence merits another review.")
    assert reopened.status == AlertStatus.NEW
    assert reopened.acknowledged_at is None
    assert reopened.resolved_at is None

    audit = manager.list_audit_records(alert.alert_id)
    assert [row["action"] for row in audit] == [
        "ALERT_CREATED", "ALERT_ACKNOWLEDGED", "ALERT_RESOLVED", "ALERT_REOPENED",
    ]
    assert [(row["previous_state"], row["new_state"]) for row in audit[1:]] == [
        ("NEW", "ACKNOWLEDGED"),
        ("ACKNOWLEDGED", "RESOLVED"),
        ("RESOLVED", "NEW"),
    ]
    assert manager.get_alert(alert.alert_id).status == AlertStatus.NEW


def test_application_and_rule_settings_persist(project_scratch: Path) -> None:
    database = initialized_database(project_scratch)
    settings = SettingsRepository(database)
    settings.set("ui.refresh_interval", 8)
    settings.set("ui.theme", {"mode": "Dark", "color": "blue"})
    assert settings.get("ui.refresh_interval") == 8
    assert settings.get("ui.theme") == {"mode": "Dark", "color": "blue"}
    with pytest.raises(ValueError, match="credentials"):
        settings.set("auth.token", "should not persist")

    rules = RuleConfigRepository(database)
    rules.set("AUTH_FAILED_BURST", enabled=True, version=1, parameters={"threshold": 5})
    stored = rules.get("AUTH_FAILED_BURST")
    assert stored is not None
    assert stored["enabled"] is True
    assert stored["version"] == 1
    assert stored["parameters"] == {"threshold": 5}


def test_retention_is_disabled_by_default_and_requires_explicit_policy(project_scratch: Path) -> None:
    now = BASE + timedelta(days=90)
    database = initialized_database(project_scratch)
    EventRepository(database).save(make_event(1, at=BASE))
    manager = AlertManager(database, clock=lambda: BASE)
    alert = manager.create_from_result(make_result(("event-1",), detected_at=BASE))
    retention = RetentionService(database, clock=lambda: now)

    disabled = retention.apply_configured_policy()
    assert disabled.enabled is False
    assert EventRepository(database).get("event-1") is not None

    retention.set_policy(enabled=True, retention_days=30)
    report = retention.apply_configured_policy()
    assert report.enabled is True
    assert report.events_deleted == 1
    assert report.detections_deleted == 1
    assert report.alerts_deleted == 1
    assert EventRepository(database).get("event-1") is None
    assert manager.get_by_detection_id(alert.detection_id) is None
    assert len(manager.list_audit_records(alert.alert_id)) == 1


def test_exports_are_safe_complete_and_never_overwrite(project_scratch: Path) -> None:
    database = initialized_database(project_scratch)
    event = make_event(
        1,
        source_type=SourceType.SIMULATED,
        description="=1+1",
        metadata={"scenario": "normal_activity"},
    )
    EventRepository(database).save(event)
    manager = AlertManager(database, clock=lambda: BASE)
    manager.create_from_result(
        make_result(
            (event.event_id,), source_type=SourceType.SIMULATED,
            explanation="=HYPERLINK('https://example.invalid')",
        )
    )
    export_root = project_scratch / "data" / "exports"
    reports = ReportService(database, export_root)

    event_csv = reports.export_events_csv("events.csv")
    with event_csv.open(encoding="utf-8", newline="") as source:
        row = next(csv.DictReader(source))
    assert row["source_type"] == "SIMULATED"
    assert row["description"].startswith("'=1+1")

    alert_csv = reports.export_alerts_csv("alerts.csv")
    with alert_csv.open(encoding="utf-8", newline="") as source:
        row = next(csv.DictReader(source))
    assert row["description"].startswith("'=HYPERLINK")
    assert event.event_id in row["related_event_ids"]

    alert_json = reports.export_alerts_json("alerts.json")
    json_alerts = json.loads(alert_json.read_text(encoding="utf-8"))
    assert json_alerts[0]["source_type"] == "SIMULATED"
    assert json_alerts[0]["related_event_ids"] == [event.event_id]

    protected = export_root / "keep.csv"
    protected.write_text("preserve", encoding="utf-8")
    with pytest.raises(FileExistsError):
        reports.export_events_csv("keep.csv")
    assert protected.read_text(encoding="utf-8") == "preserve"
    outside = project_scratch.parent / "outside.csv"
    with pytest.raises(ValueError, match="inside the configured export directory"):
        reports.export_events_csv(outside)
    assert not outside.exists()


def test_corrupt_and_unavailable_databases_raise_clear_errors(project_scratch: Path) -> None:
    corrupted = project_scratch / "corrupt.db"
    corrupted.write_bytes(b"not a sqlite database")
    with pytest.raises(DatabaseError, match="corrupt or invalid"):
        DatabaseManager(corrupted).initialize()

    directory_target = project_scratch / "is-a-directory.db"
    directory_target.mkdir()
    with pytest.raises(DatabaseError, match="unavailable or not writable"):
        DatabaseManager(directory_target).initialize()


def test_event_processing_persists_and_survives_reprocessing_after_restart(project_scratch: Path) -> None:
    database = DatabaseManager(project_scratch / "data" / "pipeline.db")
    ids = iter(("first-detection", "replacement-detection"))
    first_engine = DetectionEngine(
        clock=lambda: BASE + timedelta(minutes=1), id_factory=lambda: next(ids)
    )
    first_service = EventProcessingService(database, engine=first_engine)
    events = [
        make_event(
            index, at=BASE + timedelta(seconds=index * 5),
            metadata={"source_record_id": f"source-record-{index}"},
        )
        for index in range(5)
    ]

    first = first_service.process_events(events)
    assert first.events_received == 5
    assert first.events_persisted == 5
    assert len(first.detections) == 1
    assert len(first.alerts) == 1
    first_alert = first.alerts[0]
    assert first_alert.source_type == SourceType.REAL

    restarted = EventProcessingService(
        DatabaseManager(database.database_path),
        engine=DetectionEngine(
            clock=lambda: BASE + timedelta(minutes=2),
            id_factory=lambda: next(ids),
        ),
    )
    replayed_records = [replace(event, event_id=f"replayed-{index}") for index, event in enumerate(events)]
    again = restarted.process_events(replayed_records)
    assert again.events_persisted == 0
    assert len(again.detections) == 1
    assert len(again.alerts) == 1
    assert again.alerts[0].alert_id == first_alert.alert_id
    assert len(restarted.alerts.list_alerts()) == 1


def test_monitoring_service_database_wires_collector_callback_to_pipeline(project_scratch: Path) -> None:
    database = DatabaseManager(project_scratch / "data" / "monitoring.db")
    forwarded: list[str] = []
    service = MonitoringService(
        database,
        collectors=(),
        event_handler=lambda event: forwarded.append(event.event_id),
    )
    event = make_event(1)

    service.manager._receive_event(event)

    assert service.pipeline is not None
    assert service.pipeline.events.get(event.event_id) is not None
    assert forwarded == [event.event_id]
    assert service.drain_events() == (event,)
