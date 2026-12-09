"""Deterministic analytics and reporting tests on isolated databases."""

from __future__ import annotations

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

if __name__ == "__main__":
    import pytest

    raise SystemExit(pytest.main(["-q", str(Path(__file__))]))

from datetime import datetime, timezone
import csv
import json

import pytest

from alerts.alert_manager import AlertManager
from core.event_schema import (
    EventCategory,
    EventSource,
    EventStatus,
    EventType,
    NormalizedEvent,
    SourceType,
)
from database.db_manager import DatabaseManager
from database.repositories import EventRepository
from detection.models import DetectionResult
from detection.risk_assessment import EvidenceStrength, Severity
from services.analytics_service import AnalyticsService
from services.report_service import ReportService


UTC = timezone.utc


def _event(
    event_id: str,
    event_type: EventType,
    timestamp: str,
    *,
    username: str | None = None,
    source_ip: str | None = None,
    source_type: SourceType = SourceType.SIMULATED,
    metadata: dict[str, object] | None = None,
) -> NormalizedEvent:
    category = EventCategory.RESOURCE if event_type == EventType.RESOURCE_UPDATE else EventCategory.AUTHENTICATION if event_type in {EventType.LOGIN_FAILURE, EventType.LOGIN_SUCCESS, EventType.LOGOUT} else EventCategory.PROCESS
    status = (
        EventStatus.FAILURE if event_type == EventType.LOGIN_FAILURE
        else EventStatus.SUCCESS if event_type == EventType.LOGIN_SUCCESS
        else EventStatus.INFO
    )
    return NormalizedEvent(
        event_id=event_id,
        timestamp=timestamp,
        event_type=event_type,
        category=category,
        source=EventSource.SIMULATOR if source_type == SourceType.SIMULATED else EventSource.PSUTIL,
        source_type=source_type,
        username=username,
        source_ip=source_ip,
        status=status,
        description=f"Stored {event_type.value} fixture",
        metadata=metadata or {},
    )


def _seed_database(scratch):
    database = DatabaseManager(scratch / "analytics.db")
    database.initialize()
    events = (
        _event("failure-1", EventType.LOGIN_FAILURE, "2025-01-01T01:00:00Z", username="alice", source_ip="203.0.113.7"),
        _event("success-1", EventType.LOGIN_SUCCESS, "2025-01-01T02:00:00Z", username="alice", source_ip="203.0.113.7"),
        _event("resource-1", EventType.RESOURCE_UPDATE, "2025-01-01T03:00:00Z", metadata={"cpu_percent": 82.5, "memory_percent": 67.0}),
        _event("failure-2", EventType.LOGIN_FAILURE, "2025-01-01T03:15:00Z", username="bob", source_ip="203.0.113.7"),
        _event("process-1", EventType.PROCESS_START, "2025-02-01T01:00:00Z", source_type=SourceType.REAL),
    )
    EventRepository(database).save_many(events)
    manager = AlertManager(database, clock=lambda: datetime(2025, 1, 1, 4, tzinfo=UTC))
    detection = DetectionResult(
        detection_id="detection-1",
        incident_id="incident-1",
        rule_id="AUTH_FAILED_BURST",
        rule_name="Repeated failed logins",
        related_event_ids=("failure-1", "failure-2"),
        detected_at=datetime(2025, 1, 1, 3, 30, tzinfo=UTC),
        severity=Severity.MEDIUM,
        evidence_strength=EvidenceStrength.MEDIUM,
        source_type=SourceType.SIMULATED,
        source_names=("simulation",),
        explanation="Two failed logins were stored in the test window.",
        recommended_action="Review the related events.",
        evidence={"event_count": 2, "window_seconds": 60},
    )
    alert = manager.create_from_result(detection)
    alert = manager.acknowledge(alert.alert_id)
    return database, alert


def test_analytics_aggregates_filters_and_utc_timezone(project_scratch):
    database, _alert = _seed_database(project_scratch)
    analytics = AnalyticsService(database)
    result = analytics.calculate(
        start="2025-01-01T03:00:00+03:00",
        end="2025-01-02",
        source_type="SIMULATED",
    )
    assert result["filters"]["start_utc"] == "2025-01-01T00:00:00.000000Z"
    assert result["total_events"] == 4
    assert result["failed_login_count"] == 2
    assert result["successful_login_count"] == 1
    assert result["failed_to_successful_ratio"] == 2
    assert result["events_by_source_type"] == {"REAL": 0, "SIMULATED": 4, "DATASET": 0}
    assert result["top_usernames"][0] == {"label": "alice", "count": 2}
    assert result["top_source_identifiers"][0] == {"label": "203.0.113.7", "count": 3}
    assert result["total_detections"] == 1
    assert result["detection_rule_frequency"][0]["rule_id"] == "AUTH_FAILED_BURST"
    assert result["alerts_by_status"]["ACKNOWLEDGED"] == 1
    assert result["resource_timeline"] == ({
        "timestamp_utc": "2025-01-01T03:00:00.000000Z",
        "source_type": "SIMULATED",
        "cpu_percent": 82.5,
        "memory_percent": 67.0,
    },)


def test_filters_apply_to_alerts_detections_and_event_types(project_scratch):
    database, alert = _seed_database(project_scratch)
    analytics = AnalyticsService(database)
    result = analytics.calculate(
        start="2025-01-01",
        end="2025-01-01",
        severity="MEDIUM",
        status="ACKNOWLEDGED",
        event_type="LOGIN_FAILURE",
        source_type="SIMULATED",
    )
    assert result["total_events"] == 2
    assert result["failed_login_count"] == 2
    assert result["successful_login_count"] == 0
    assert result["failed_to_successful_ratio"] is None
    assert result["total_alerts"] == 1
    assert result["alerts_by_severity"]["MEDIUM"] == 1
    assert result["alerts_by_status"]["ACKNOWLEDGED"] == 1
    assert alert.status.value == "ACKNOWLEDGED"


def test_empty_dataset_and_invalid_ranges(project_scratch):
    database = DatabaseManager(project_scratch / "empty.db")
    analytics = AnalyticsService(database)
    result = analytics.calculate()
    assert result["total_events"] == 0
    assert result["total_detections"] == 0
    assert result["total_alerts"] == 0
    assert result["failed_to_successful_ratio"] is None
    assert result["event_timeline"] == ()
    assert result["resource_timeline"] == ()
    with pytest.raises(ValueError, match="on or before"):
        analytics.calculate(start="2025-02-02", end="2025-02-01")
    with pytest.raises(ValueError, match="timezone"):
        analytics.calculate(start=datetime(2025, 1, 1))
    with pytest.raises(ValueError, match="event_type"):
        analytics.calculate(event_type="LOGON")


def test_security_and_incident_report_content(project_scratch):
    database, alert = _seed_database(project_scratch)
    reports = ReportService(database, project_scratch / "exports")
    summary = reports.generate_security_summary_report(
        start="2025-01-01", end="2025-01-02", source_type="SIMULATED"
    )
    assert summary["report_type"] == "SECURITY_SUMMARY"
    assert summary["total_events"] == 4
    assert summary["total_detections"] == 1
    assert summary["alerts_by_severity"]["MEDIUM"] == 1
    assert summary["alerts_by_status"]["ACKNOWLEDGED"] == 1
    assert summary["top_detection_rules"][0]["rule_id"] == "AUTH_FAILED_BURST"
    assert summary["limitations"]
    assert str(summary["generated_at_utc"]).endswith("Z")

    incident = reports.generate_incident_detail_report(alert.alert_id)
    assert incident["alert"]["alert_id"] == alert.alert_id
    assert incident["severity"] == "MEDIUM"
    assert incident["current_status"] == "ACKNOWLEDGED"
    assert incident["evidence"]["event_count"] == 2
    assert len(incident["related_events"]) == 2
    assert [item["timestamp_utc"] for item in incident["timeline"]] == sorted(
        item["timestamp_utc"] for item in incident["timeline"]
    )
    assert incident["analyst_actions"]


def test_filtered_csv_and_json_exports_are_exclusive_and_valid(project_scratch):
    database, alert = _seed_database(project_scratch)
    reports = ReportService(database, project_scratch / "exports")
    events_csv = reports.export_events_csv(
        "filtered.csv", start="2025-01-01", end="2025-01-01", event_type="LOGIN_FAILURE"
    )
    with events_csv.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source))
    assert len(rows) == 2
    assert {row["event_id"] for row in rows} == {"failure-1", "failure-2"}
    assert all(row["source_type"] == "SIMULATED" for row in rows)
    with pytest.raises(FileExistsError):
        reports.export_events_csv("filtered.csv")

    events_json = reports.export_events_json("events.json", source_type="REAL")
    assert [row["event_id"] for row in json.loads(events_json.read_text(encoding="utf-8"))] == ["process-1"]
    alerts_json = reports.export_alerts_json("alerts.json", status="ACKNOWLEDGED")
    assert json.loads(alerts_json.read_text(encoding="utf-8"))[0]["alert_id"] == alert.alert_id
    detections_json = reports.export_detections_json(
        "detections.json", start="2025-01-01", end="2025-01-01",
        severity="MEDIUM", source_type="SIMULATED",
    )
    assert json.loads(detections_json.read_text(encoding="utf-8"))[0]["rule_id"] == "AUTH_FAILED_BURST"
    with pytest.raises(ValueError, match="severity"):
        reports.export_detections_json("invalid-detections.json", severity="UNKNOWN")
    summary_json = reports.export_security_summary_json("summary.json", start="2025-01-01", end="2025-01-02")
    assert json.loads(summary_json.read_text(encoding="utf-8"))["total_events"] == 4
    incident_json = reports.export_incident_detail_json(alert.alert_id, "incident.json")
    assert json.loads(incident_json.read_text(encoding="utf-8"))["current_status"] == "ACKNOWLEDGED"


def test_pdf_export_is_conditional_on_matplotlib(project_scratch):
    database, _alert = _seed_database(project_scratch)
    reports = ReportService(database, project_scratch / "exports")
    if not reports.pdf_available:
        with pytest.raises(RuntimeError, match="requires Matplotlib"):
            reports.export_security_summary_pdf("summary.pdf")
    else:
        path = reports.export_security_summary_pdf("summary.pdf")
        assert path.read_bytes().startswith(b"%PDF")
