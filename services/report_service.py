"""Safe local CSV and JSON exports for persisted events and alerts."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, is_dataclass
from datetime import date, datetime, timezone
import csv
import importlib.util
import json
import os
from pathlib import Path
from typing import TextIO
import textwrap
from enum import Enum
from uuid import uuid4

from alerts.alert_manager import Alert, AlertManager
from config.settings import load_settings
from database.db_manager import DatabaseManager
from database.repositories import DetectionRepository, EventRepository
from services.analytics_service import AnalyticsService, normalize_date_bounds

_PAGE_SIZE = 1000


class ReportService:
    """Export bounded, provenance-aware data without overwriting existing files."""

    def __init__(
        self,
        database: DatabaseManager,
        export_directory: Path | str | None = None,
    ) -> None:
        self.database = database
        configured_export_directory = export_directory or load_settings().export_directory
        self.export_directory = Path(configured_export_directory).expanduser().resolve()
        self.database.initialize()
        self.events = EventRepository(database)
        self.detections = DetectionRepository(database)
        self.alerts = AlertManager(database)
        self.analytics = AnalyticsService(database)

    @property
    def pdf_available(self) -> bool:
        """Return whether Matplotlib's built-in PDF backend can be imported."""
        if importlib.util.find_spec("matplotlib") is None:
            return False
        try:
            from matplotlib.backends.backend_pdf import PdfPages  # noqa: F401
        except (ImportError, RuntimeError, OSError):
            return False
        return True

    def export_events_csv(
        self,
        destination: Path | str | None = None,
        *,
        start: datetime | date | str | None = None,
        end: datetime | date | str | None = None,
        event_type: str | None = None,
        source_type: str | None = None,
    ) -> Path:
        fields = (
            "event_id", "occurred_at_utc", "event_type", "category", "event_status", "source_type",
            "source_name", "actor_ref", "source_identifier", "process_name", "process_id",
            "process_metadata", "description", "metadata",
        )
        start_utc, end_utc = normalize_date_bounds(start, end)
        target = self._target(destination, prefix="events", extension=".csv")
        with _exclusive_text_file(target, newline="") as output:
            writer = csv.DictWriter(output, fieldnames=fields)
            writer.writeheader()
            for event in self._all_events(
                start=start_utc, end=end_utc, event_type=event_type,
                source_type=source_type,
            ):
                row = {field: event.get(field) for field in fields}
                row["source_type"] = event.get("source_type")
                writer.writerow({key: _csv_safe(value) for key, value in row.items()})
        return target

    def export_alerts_csv(
        self,
        destination: Path | str | None = None,
        *,
        start: datetime | date | str | None = None,
        end: datetime | date | str | None = None,
        severity: str | None = None,
        status: str | None = None,
        source_type: str | None = None,
    ) -> Path:
        fields = (
            "alert_id", "detection_id", "rule_id", "title", "description", "severity",
            "confidence", "source_type", "created_at", "updated_at", "status",
            "related_event_ids", "recommended_action", "acknowledged_at", "resolved_at",
            "resolution_note",
        )
        start_utc, end_utc = normalize_date_bounds(start, end)
        target = self._target(destination, prefix="alerts", extension=".csv")
        with _exclusive_text_file(target, newline="") as output:
            writer = csv.DictWriter(output, fieldnames=fields)
            writer.writeheader()
            for alert in self._all_alerts(
                start=start_utc, end=end_utc, severity=severity,
                status=status, source_type=source_type,
            ):
                row = alert.to_dict()
                row["related_event_ids"] = json.dumps(row["related_event_ids"], ensure_ascii=False)
                writer.writerow({key: _csv_safe(row.get(key)) for key in fields})
        return target

    def export_alerts_json(
        self,
        destination: Path | str | None = None,
        *,
        start: datetime | date | str | None = None,
        end: datetime | date | str | None = None,
        severity: str | None = None,
        status: str | None = None,
        source_type: str | None = None,
    ) -> Path:
        start_utc, end_utc = normalize_date_bounds(start, end)
        target = self._target(destination, prefix="alerts", extension=".json")
        with _exclusive_text_file(target) as output:
            output.write("[\n")
            first = True
            for alert in self._all_alerts(
                start=start_utc, end=end_utc, severity=severity,
                status=status, source_type=source_type,
            ):
                if not first:
                    output.write(",\n")
                json.dump(
                    alert.to_dict(), output, ensure_ascii=False, sort_keys=True,
                    indent=2, allow_nan=False,
                )
                first = False
            output.write("\n]\n")
        return target

    def export_events_json(
        self,
        destination: Path | str | None = None,
        *,
        start: datetime | date | str | None = None,
        end: datetime | date | str | None = None,
        event_type: str | None = None,
        source_type: str | None = None,
    ) -> Path:
        start_utc, end_utc = normalize_date_bounds(start, end)
        target = self._target(destination, prefix="events", extension=".json")
        with _exclusive_text_file(target) as output:
            _write_json_array(
                output,
                self._all_events(
                    start=start_utc, end=end_utc,
                    event_type=event_type, source_type=source_type,
                ),
            )
        return target

    def export_detections_json(
        self,
        destination: Path | str | None = None,
        *,
        start: datetime | date | str | None = None,
        end: datetime | date | str | None = None,
        severity: str | None = None,
        source_type: str | None = None,
    ) -> Path:
        start_utc, end_utc = normalize_date_bounds(start, end)
        selected_severity = _enum_filter(severity, {"LOW", "MEDIUM", "HIGH", "CRITICAL"}, "severity")
        selected_source = _enum_filter(source_type, {"REAL", "SIMULATED"}, "source_type")
        target = self._target(destination, prefix="detections", extension=".json")
        with _exclusive_text_file(target) as output:
            _write_json_array(
                output,
                (
                    detection for detection in self._all_detections()
                    if _matches_detection(
                        detection, start=start_utc, end=end_utc,
                        severity=selected_severity, source_type=selected_source,
                    )
                ),
            )
        return target

    def generate_security_summary_report(
        self,
        *,
        start: datetime | date | str | None = None,
        end: datetime | date | str | None = None,
        severity: str | None = None,
        status: str | None = None,
        event_type: str | None = None,
        source_type: str | None = None,
    ) -> dict[str, object]:
        analytics = self.analytics.calculate(
            start=start, end=end, severity=severity, status=status,
            event_type=event_type, source_type=source_type,
        )
        rules = analytics["detection_rule_frequency"]
        observations: list[str] = []
        if analytics["total_events"] == 0:
            observations.append("No events matching the selected filters are stored.")
        else:
            observations.append(
                f"{analytics['total_events']} stored events match the selected event filters."
            )
        if analytics["failed_login_count"]:
            observations.append(
                f"{analytics['failed_login_count']} failed login event(s) are stored in the selected range."
            )
        if analytics["successful_login_count"] == 0:
            observations.append(
                "No successful login events were stored in the selected range; a failed-to-successful ratio is unavailable."
            )
        if rules:
            first = rules[0]
            observations.append(
                f"The most frequent stored detection rule is {first['rule_name']} ({first['count']} result(s))."
            )
        if analytics["resource_timeline"]:
            observations.append(
                f"{len(analytics['resource_timeline'])} historical resource observation(s) are available; gaps represent missing samples."
            )
        limitations = [
            "Counts describe records stored by OS Sentinel and depend on collector availability, permissions, and monitoring configuration.",
            "A missing event or resource sample is not evidence that the activity did not occur.",
            "Detection results and alerts are indicators for review, not confirmation of compromise.",
            "The failed-to-successful login ratio is null when no successful login events were stored.",
        ]
        return {
            "report_type": "SECURITY_SUMMARY",
            "generated_at_utc": _now_utc(),
            "date_range": {
                "start_utc": analytics["filters"]["start_utc"],
                "end_utc": analytics["filters"]["end_utc"],
            },
            "filters": analytics["filters"],
            "total_events": analytics["total_events"],
            "failed_login_count": analytics["failed_login_count"],
            "successful_login_count": analytics["successful_login_count"],
            "failed_to_successful_ratio": analytics["failed_to_successful_ratio"],
            "total_detections": analytics["total_detections"],
            "total_alerts": analytics["total_alerts"],
            "alerts_by_severity": analytics["alerts_by_severity"],
            "alerts_by_status": analytics["alerts_by_status"],
            "events_by_source_type": analytics["events_by_source_type"],
            "top_detection_rules": rules,
            "key_observations": observations,
            "limitations": limitations,
        }

    def generate_incident_detail_report(self, alert_id: str) -> dict[str, object]:
        alert = self.alerts.get_alert(alert_id)
        detection = self.detections.get(alert.detection_id)
        events = tuple(
            event for event_id in alert.related_event_ids
            if (event := self.events.get(event_id)) is not None
        )
        audit = self.alerts.list_audit_records(alert_id)
        timeline = [
            {
                "timestamp_utc": str(event["occurred_at_utc"]),
                "record_type": "EVENT",
                "summary": str(event["description"]),
                "event_id": str(event["event_id"]),
            }
            for event in events
        ]
        timeline.extend(
            {
                "timestamp_utc": str(record["occurred_at_utc"]),
                "record_type": "ANALYST_ACTION" if record["action"] != "ALERT_CREATED" else "ALERT_CREATED",
                "summary": str(record["explanation"]),
                "action": str(record["action"]),
                "previous_state": record.get("previous_state"),
                "new_state": record.get("new_state"),
            }
            for record in audit
        )
        timeline.sort(key=lambda item: str(item["timestamp_utc"]))
        return {
            "report_type": "INCIDENT_DETAIL",
            "generated_at_utc": _now_utc(),
            "alert": alert.to_dict(),
            "detection_rule": {
                "rule_id": alert.rule_id,
                "rule_name": detection.get("rule_name") if detection else alert.rule_id,
            },
            "severity": alert.severity.value,
            "current_status": alert.status.value,
            "evidence": detection.get("evidence", {}) if detection else {},
            "related_events": events,
            "timeline": timeline,
            "analyst_actions": tuple(
                entry for entry in timeline if entry["record_type"] == "ANALYST_ACTION"
            ),
            "audit_history": audit,
            "limitations": [
                "This report contains only the related records currently stored in the local database.",
                "An alert is a rule-based indicator for investigation, not confirmation of compromise.",
            ],
        }

    def export_security_summary_json(
        self,
        destination: Path | str | None = None,
        **filters: object,
    ) -> Path:
        report = self.generate_security_summary_report(**filters)  # type: ignore[arg-type]
        target = self._target(destination, prefix="security_summary", extension=".json")
        with _exclusive_text_file(target) as output:
            json.dump(report, output, ensure_ascii=False, sort_keys=True, indent=2, default=_json_default, allow_nan=False)
            output.write("\n")
        return target

    def export_incident_detail_json(
        self, alert_id: str, destination: Path | str | None = None
    ) -> Path:
        report = self.generate_incident_detail_report(alert_id)
        target = self._target(destination, prefix="incident", extension=".json")
        with _exclusive_text_file(target) as output:
            json.dump(report, output, ensure_ascii=False, sort_keys=True, indent=2, default=_json_default, allow_nan=False)
            output.write("\n")
        return target

    def export_security_summary_pdf(
        self, destination: Path | str | None = None, **filters: object
    ) -> Path:
        report = self.generate_security_summary_report(**filters)  # type: ignore[arg-type]
        return self._export_pdf(report, destination, prefix="security_summary")

    def export_incident_detail_pdf(
        self, alert_id: str, destination: Path | str | None = None
    ) -> Path:
        return self._export_pdf(
            self.generate_incident_detail_report(alert_id), destination, prefix="incident"
        )

    def _export_pdf(
        self, report: dict[str, object], destination: Path | str | None, *, prefix: str
    ) -> Path:
        if not self.pdf_available:
            raise RuntimeError("PDF export requires Matplotlib; install the project requirements in .venv.")
        target = self._target(destination, prefix=prefix, extension=".pdf")
        try:
            from matplotlib.backends.backend_pdf import PdfPages
            from matplotlib.figure import Figure

            # Reserve the destination exclusively before PdfPages opens it.
            with target.open("xb"):
                pass
            lines = _report_lines(report)
            with PdfPages(target) as pdf:
                for start in range(0, max(1, len(lines)), 55):
                    figure = Figure(figsize=(8.27, 11.69), facecolor="white")
                    axis = figure.add_axes((0.07, 0.05, 0.86, 0.9))
                    axis.axis("off")
                    axis.text(
                        0.0, 1.0, "\n".join(lines[start : start + 55]),
                        va="top", ha="left", fontsize=8.5, family="DejaVu Sans",
                    )
                    if start == 0:
                        axis.set_title(str(report["report_type"]).replace("_", " "), loc="left", pad=12)
                    pdf.savefig(figure, bbox_inches="tight")
                    figure.clear()
            return target
        except Exception:
            target.unlink(missing_ok=True)
            raise

    def export_csv(self, destination: str | Path) -> Path:
        """Backward-compatible name for exporting alerts as CSV."""
        return self.export_alerts_csv(destination)

    def _all_events(
        self,
        *,
        start: datetime | str | None = None,
        end: datetime | str | None = None,
        event_type: str | None = None,
        source_type: str | None = None,
    ) -> Iterator[dict[str, object]]:
        offset = 0
        while True:
            page = self.events.list_events(
                start=start, end=end, event_type=event_type, source_type=source_type,
                limit=_PAGE_SIZE, offset=offset,
            )
            if not page:
                return
            yield from page
            offset += len(page)

    def _all_alerts(
        self,
        *,
        start: datetime | str | None = None,
        end: datetime | str | None = None,
        severity: str | None = None,
        status: str | None = None,
        source_type: str | None = None,
    ) -> Iterator[Alert]:
        offset = 0
        while True:
            page = self.alerts.list_alerts(
                start=start, end=end, severity=severity, status=status,
                source_type=source_type,
                limit=_PAGE_SIZE, offset=offset,
            )
            page_size = len(page)
            if not page_size:
                return
            yield from page
            offset += page_size

    def _all_detections(self) -> Iterator[dict[str, object]]:
        offset = 0
        while True:
            page = self.detections.list_results(limit=_PAGE_SIZE, offset=offset)
            if not page:
                return
            yield from page
            offset += len(page)

    def _target(self, destination: Path | str | None, *, prefix: str, extension: str) -> Path:
        self.export_directory.mkdir(parents=True, exist_ok=True)
        if destination is None:
            timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            candidate = self.export_directory / f"{prefix}_{timestamp}_{uuid4().hex[:8]}{extension}"
        else:
            supplied = Path(destination).expanduser()
            candidate = supplied if supplied.is_absolute() else self.export_directory / supplied
        if candidate.suffix.casefold() != extension:
            raise ValueError(f"Export path must use the {extension} extension.")
        resolved = candidate.resolve(strict=False)
        if not resolved.is_relative_to(self.export_directory):
            raise ValueError("Export path must remain inside the configured export directory.")
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved = resolved.resolve(strict=False)
        if not resolved.is_relative_to(self.export_directory):
            raise ValueError("Export path must remain inside the configured export directory.")
        if resolved.exists():
            raise FileExistsError(f"Export already exists and was not overwritten: {resolved}")
        return resolved


@contextmanager
def _exclusive_text_file(path: Path, *, newline: str | None = None) -> Iterator[TextIO]:
    """Create exclusively so concurrent exports cannot overwrite a file."""
    output = path.open("x", encoding="utf-8", newline=newline)
    try:
        yield output
        output.flush()
        os.fsync(output.fileno())
    except BaseException:
        output.close()
        path.unlink(missing_ok=True)
        raise
    else:
        output.close()


def _csv_safe(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False)
    text = str(value)
    if text.lstrip(" \t\r\n\x00\ufeff").startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def _write_json_array(output: TextIO, records: Iterator[object]) -> None:
    output.write("[\n")
    first = True
    for record in records:
        if not first:
            output.write(",\n")
        json.dump(
            record, output, ensure_ascii=False, sort_keys=True,
            indent=2, default=_json_default, allow_nan=False,
        )
        first = False
    output.write("\n]\n")


def _enum_filter(value: str | None, allowed: set[str], field: str) -> str | None:
    if value is None or (isinstance(value, str) and value.strip().upper() in {"", "ALL"}):
        return None
    if not isinstance(value, str) or value.strip().upper() not in allowed:
        raise ValueError(f"{field} is not a supported value.")
    return value.strip().upper()


def _matches_detection(
    detection: dict[str, object],
    *,
    start: str | None,
    end: str | None,
    severity: str | None,
    source_type: str | None,
) -> bool:
    evaluated_at = str(detection.get("evaluated_at_utc", ""))
    return not (
        (start is not None and evaluated_at < start)
        or (end is not None and evaluated_at > end)
        or (severity is not None and detection.get("severity") != severity)
        or (source_type is not None and detection.get("source_type", detection.get("source_mode")) != source_type)
    )


def _now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _json_default(value: object) -> object:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value):
        return asdict(value)
    raise TypeError(f"{type(value).__name__} cannot be represented as JSON.")


def _report_lines(report: dict[str, object]) -> list[str]:
    lines: list[str] = []
    for key, value in report.items():
        lines.append(key.replace("_", " ").title() + ":")
        serialized = json.dumps(
            value, ensure_ascii=False, sort_keys=True, indent=2,
            default=_json_default, allow_nan=False,
        )
        for line in serialized.splitlines():
            wrapped = textwrap.wrap(line, width=100, subsequent_indent="  ") or [""]
            lines.extend("  " + item for item in wrapped)
        lines.append("")
    return lines
