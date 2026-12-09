"""Read-only database-backed dashboard summaries and histories."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from alerts.alert_manager import Alert, AlertManager
from core.event_schema import format_timestamp
from database.db_manager import DatabaseManager
from database.repositories import DetectionRepository, EventRepository


class DashboardService:
    """Provide bounded, provenance-aware data for dashboard pages."""

    def __init__(self, database: DatabaseManager) -> None:
        self.database = database
        self.events = EventRepository(database)
        self.detections = DetectionRepository(database)
        self.alerts = AlertManager(database)

    def overview(self, *, hours: int = 24) -> dict[str, object]:
        """Return actual totals, recent records, charts, and resource observations."""
        if isinstance(hours, bool) or not isinstance(hours, int) or not 1 <= hours <= 24 * 30:
            raise ValueError("hours must be between 1 and 720.")
        now = datetime.now(timezone.utc)
        hourly = hours <= 48
        step = timedelta(hours=1) if hourly else timedelta(days=1)
        bucket_start = now.replace(minute=0, second=0, microsecond=0) if hourly else now.replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        count = hours if hourly else max(1, (hours + 23) // 24)
        first_bucket = bucket_start - step * (count - 1)
        start_text = format_timestamp(first_bucket)
        end_text = format_timestamp(now)
        bucket_format = "strftime('%Y-%m-%dT%H:00:00Z', occurred_at_utc)" if hourly else "substr(occurred_at_utc, 1, 10)"

        with self.database.connection() as connection:
            total_events = int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            provenance_rows = connection.execute(
                "SELECT source_type, COUNT(*) FROM events GROUP BY source_type"
            ).fetchall()
            provenance = {str(row[0]): int(row[1]) for row in provenance_rows}
            event_rows = connection.execute(
                f"SELECT {bucket_format} AS bucket, COUNT(*) FROM events "
                "WHERE occurred_at_utc >= ? AND occurred_at_utc <= ? "
                "GROUP BY bucket ORDER BY bucket",
                (start_text, end_text),
            ).fetchall()
            series_values = {str(row[0]): int(row[1]) for row in event_rows if row[0] is not None}
            source_rows = connection.execute(
                "SELECT source_type, source_name, COUNT(*) FROM events WHERE occurred_at_utc >= ? "
                "AND occurred_at_utc <= ? GROUP BY source_type, source_name "
                "ORDER BY COUNT(*) DESC, source_type, source_name",
                (start_text, end_text),
            ).fetchall()
            alert_rows = connection.execute(
                "SELECT COUNT(*), SUM(CASE WHEN status = 'NEW' THEN 1 ELSE 0 END), "
                "SUM(CASE WHEN status = 'RESOLVED' THEN 1 ELSE 0 END), "
                "SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) FROM alerts"
            ).fetchone()
            severity_rows = connection.execute(
                "SELECT severity, COUNT(*) FROM alerts GROUP BY severity"
            ).fetchall()

        series: list[dict[str, object]] = []
        for index in range(count):
            bucket = first_bucket + step * index
            key = bucket.strftime("%Y-%m-%dT%H:00:00Z") if hourly else bucket.strftime("%Y-%m-%d")
            series.append({"label": bucket.strftime("%H:%M" if hourly else "%d %b"), "count": series_values.get(key, 0)})

        recent_events = self.events.list_events(limit=8, order="desc")
        recent_alerts = self.alerts.list_alerts(limit=8)
        resource_rows = self.events.list_events(event_type="RESOURCE_UPDATE", limit=1, order="desc")
        resource = None
        if resource_rows:
            event = resource_rows[0]
            metadata = event.get("metadata")
            resource = {
                "cpu_percent": metadata.get("cpu_percent") if isinstance(metadata, dict) else None,
                "memory_percent": metadata.get("memory_percent") if isinstance(metadata, dict) else None,
                "source_type": event.get("source_type"),
                "timestamp": event.get("occurred_at_utc"),
            }

        alert_summary = alert_rows or (0, 0, 0, 0)
        return {
            "total_events": total_events,
            "real_events": provenance.get("REAL", 0),
            "simulated_events": provenance.get("SIMULATED", 0),
            "dataset_events": provenance.get("DATASET", 0),
            "total_alerts": int(alert_summary[0] or 0),
            "new_alerts": int(alert_summary[1] or 0),
            "resolved_alerts": int(alert_summary[2] or 0),
            "critical_alerts": int(alert_summary[3] or 0),
            "alerts_by_severity": {str(row[0]): int(row[1]) for row in severity_rows},
            "event_series": tuple(series),
            "event_sources": tuple(
                {
                    "label": f"{row[0]} · {row[1]}",
                    "count": int(row[2]),
                }
                for row in source_rows
            ),
            "recent_events": recent_events,
            "recent_alerts": recent_alerts,
            "resource": resource,
            "period_start_utc": start_text,
            "period_end_utc": end_text,
        }

    def list_events(self, **filters: object) -> tuple[dict[str, object], ...]:
        return self.events.list_events(**filters)  # type: ignore[arg-type]

    def list_alerts(self, **filters: object) -> tuple[Alert, ...]:
        return self.alerts.list_alerts(**filters)  # type: ignore[arg-type]

    def list_detections(self, *, limit: int = 500, offset: int = 0) -> tuple[dict[str, object], ...]:
        return self.detections.list_results(limit=limit, offset=offset)
