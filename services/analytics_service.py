"""Database-backed security analytics with explicit UTC filter semantics."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone
import json
import math
import sqlite3
from typing import Any

from alerts.alert_manager import AlertStatus
from core.event_schema import EventType, SourceType, format_timestamp, parse_timestamp
from database.db_manager import DatabaseManager
from detection.risk_assessment import Severity

_TOP_LIMIT = 10
_RESOURCE_LIMIT = 2000


def normalize_date_bounds(
    start: datetime | date | str | None,
    end: datetime | date | str | None,
) -> tuple[str | None, str | None]:
    """Normalize aware timestamps and inclusive UTC date bounds."""
    return _date_range(start, end)


class AnalyticsService:
    """Calculate counts and trends from records actually stored in SQLite.

    Date-only bounds are interpreted as UTC dates, with the end date inclusive.
    Missing event/resource observations are not synthesized into the output.
    """

    def __init__(self, database: DatabaseManager) -> None:
        self.database = database
        self.database.initialize()

    def calculate(
        self,
        *,
        start: datetime | date | str | None = None,
        end: datetime | date | str | None = None,
        severity: str | None = None,
        status: str | None = None,
        event_type: str | None = None,
        source_type: str | None = None,
    ) -> dict[str, object]:
        start_utc, end_utc = _date_range(start, end)
        selected_severity = _choice(severity, {item.value for item in Severity}, "severity")
        selected_status = _choice(status, {item.value for item in AlertStatus}, "status")
        selected_event = _choice(event_type, {item.value for item in EventType}, "event_type")
        selected_source = _choice(source_type, {item.value for item in SourceType}, "source_type")

        event_where, event_parameters = _where(
            "occurred_at_utc", start_utc, end_utc,
            ("event_type", selected_event), ("source_type", selected_source),
        )
        alert_where, alert_parameters = _where(
            "created_at_utc", start_utc, end_utc,
            ("severity", selected_severity), ("status", selected_status),
            ("source_type", selected_source),
        )
        detection_where, detection_parameters = _where(
            "evaluated_at_utc", start_utc, end_utc,
            ("severity", selected_severity), ("source_type", selected_source),
        )
        bucket_format, bucket_kind = _bucket(start_utc, end_utc)
        alert_bucket_format = bucket_format.replace("occurred_at_utc", "created_at_utc")

        with self.database.connection() as connection:
            total_events = int(_scalar(connection, f"SELECT COUNT(*) FROM events{event_where}", event_parameters))
            login_counts = connection.execute(
                "SELECT "
                "SUM(CASE WHEN event_type = 'LOGIN_FAILURE' THEN 1 ELSE 0 END), "
                "SUM(CASE WHEN event_type = 'LOGIN_SUCCESS' THEN 1 ELSE 0 END) "
                f"FROM events{event_where}", event_parameters,
            ).fetchone()
            by_source_rows = connection.execute(
                "SELECT source_type, COUNT(*) FROM events" + event_where
                + " GROUP BY source_type", event_parameters,
            ).fetchall()
            top_users = _top_values(connection, "actor_ref", event_where, event_parameters)
            top_sources = _top_values(connection, "source_identifier", event_where, event_parameters)
            event_rows = connection.execute(
                f"SELECT {bucket_format} AS bucket, COUNT(*) AS total FROM events"
                f"{event_where} GROUP BY bucket ORDER BY bucket",
                event_parameters,
            ).fetchall()
            login_predicate = (
                event_where + (" AND " if event_where else " WHERE ")
                + "event_type IN ('LOGIN_FAILURE', 'LOGIN_SUCCESS')"
            )
            login_rows = connection.execute(
                f"SELECT {bucket_format} AS bucket, event_type, COUNT(*) AS total FROM events"
                f"{login_predicate} GROUP BY bucket, event_type ORDER BY bucket",
                event_parameters,
            ).fetchall()
            severity_rows = connection.execute(
                "SELECT severity, COUNT(*) FROM alerts" + alert_where + " GROUP BY severity",
                alert_parameters,
            ).fetchall()
            status_rows = connection.execute(
                "SELECT status, COUNT(*) FROM alerts" + alert_where + " GROUP BY status",
                alert_parameters,
            ).fetchall()
            total_alerts = int(_scalar(connection, "SELECT COUNT(*) FROM alerts" + alert_where, alert_parameters))
            total_detections = int(_scalar(
                connection,
                "SELECT COUNT(*) FROM detection_results WHERE matched = 1"
                + (" AND " + detection_where[7:] if detection_where else ""),
                detection_parameters,
            ))
            rule_rows = connection.execute(
                "SELECT rule_id, rule_name, COUNT(*) AS total FROM detection_results WHERE matched = 1"
                + (" AND " + detection_where[7:] if detection_where else "")
                + " GROUP BY rule_id, rule_name ORDER BY total DESC, rule_id LIMIT ?",
                (*detection_parameters, _TOP_LIMIT),
            ).fetchall()
            alert_trend_rows = connection.execute(
                f"SELECT {alert_bucket_format} AS bucket, COUNT(*) AS total FROM alerts"
                f"{alert_where} GROUP BY bucket ORDER BY bucket",
                alert_parameters,
            ).fetchall()
            resource_where, resource_parameters = _where(
                "occurred_at_utc", start_utc, end_utc,
                ("event_type", EventType.RESOURCE_UPDATE.value if selected_event in (None, EventType.RESOURCE_UPDATE.value) else selected_event),
                ("source_type", selected_source),
            )
            resource_rows = connection.execute(
                "SELECT occurred_at_utc, source_type, details_json FROM events"
                + resource_where + " ORDER BY occurred_at_utc DESC LIMIT ?",
                (*resource_parameters, _RESOURCE_LIMIT),
            ).fetchall()

        failed = int(login_counts[0] or 0)
        successful = int(login_counts[1] or 0)
        ratio = (failed / successful) if successful else None
        source_counts = {str(row[0]): int(row[1]) for row in by_source_rows}
        severity_counts = {str(row[0]): int(row[1]) for row in severity_rows}
        status_counts = {str(row[0]): int(row[1]) for row in status_rows}

        login_buckets: dict[str, dict[str, int]] = {}
        for row in login_rows:
            label = str(row[0])
            login_buckets.setdefault(label, {"LOGIN_SUCCESS": 0, "LOGIN_FAILURE": 0})[
                str(row[1])
            ] = int(row[2])

        resources = []
        for row in reversed(resource_rows):
            try:
                metadata = json.loads(str(row["details_json"]))
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(metadata, dict):
                continue
            cpu = _percent(metadata.get("cpu_percent"))
            memory = _percent(metadata.get("memory_percent"))
            if cpu is None and memory is None:
                continue
            resources.append({
                "timestamp_utc": str(row["occurred_at_utc"]),
                "source_type": str(row["source_type"]),
                "cpu_percent": cpu,
                "memory_percent": memory,
            })

        return {
            "filters": {
                "start_utc": start_utc,
                "end_utc": end_utc,
                "severity": selected_severity,
                "status": selected_status,
                "event_type": selected_event,
                "source_type": selected_source,
            },
            "bucket_kind": bucket_kind,
            "total_events": total_events,
            "failed_login_count": failed,
            "successful_login_count": successful,
            "failed_to_successful_ratio": ratio,
            "total_detections": total_detections,
            "total_alerts": total_alerts,
            "alerts_by_severity": {
                level: severity_counts.get(level, 0)
                for level in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
            },
            "alerts_by_status": {
                state: status_counts.get(state, 0)
                for state in ("NEW", "ACKNOWLEDGED", "RESOLVED")
            },
            "events_by_source_type": {
                mode: source_counts.get(mode, 0) for mode in ("REAL", "SIMULATED", "DATASET")
            },
            "top_usernames": top_users,
            "top_source_identifiers": top_sources,
            "detection_rule_frequency": tuple(
                {"rule_id": str(row[0]), "rule_name": str(row[1]), "count": int(row[2])}
                for row in rule_rows
            ),
            "event_timeline": tuple(
                {"label": str(row[0]), "count": int(row[1])} for row in event_rows if row[0] is not None
            ),
            "alert_trends": tuple(
                {"label": str(row[0]), "count": int(row[1])} for row in alert_trend_rows if row[0] is not None
            ),
            "login_timeline": tuple(
                {"label": label, **values} for label, values in sorted(login_buckets.items())
            ),
            "resource_timeline": tuple(resources),
            "resource_truncated": len(resource_rows) >= _RESOURCE_LIMIT,
        }


def _date_range(
    start: datetime | date | str | None,
    end: datetime | date | str | None,
) -> tuple[str | None, str | None]:
    normalized_start = _bound(start, is_end=False)
    normalized_end = _bound(end, is_end=True)
    if normalized_start and normalized_end and normalized_start > normalized_end:
        raise ValueError("start date must be on or before end date.")
    return (
        format_timestamp(normalized_start) if normalized_start else None,
        format_timestamp(normalized_end) if normalized_end else None,
    )


def _bound(value: datetime | date | str | None, *, is_end: bool) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return parse_timestamp(value)
    if isinstance(value, date):
        return datetime.combine(value, time.max if is_end else time.min, timezone.utc)
    if isinstance(value, str):
        raw = value.strip()
        try:
            day = date.fromisoformat(raw)
        except ValueError:
            return parse_timestamp(raw)
        if day.isoformat() == raw:
            return datetime.combine(day, time.max if is_end else time.min, timezone.utc)
        return parse_timestamp(raw)
    raise ValueError("date filters must be timezone-aware datetimes or ISO date text.")


def _choice(value: str | None, allowed: set[str], name: str) -> str | None:
    if value is None or (isinstance(value, str) and value.strip().upper() in {"", "ALL"}):
        return None
    if not isinstance(value, str):
        raise ValueError(f"{name} must be text or None.")
    normalized = value.strip().upper()
    if normalized not in allowed:
        raise ValueError(f"{name} is not a supported value.")
    return normalized


def _where(
    time_column: str,
    start: str | None,
    end: str | None,
    *filters: tuple[str, str | None],
) -> tuple[str, tuple[object, ...]]:
    clauses: list[str] = []
    parameters: list[object] = []
    if start is not None:
        clauses.append(f"{time_column} >= ?")
        parameters.append(start)
    if end is not None:
        clauses.append(f"{time_column} <= ?")
        parameters.append(end)
    for column, value in filters:
        if value is not None:
            clauses.append(f"{column} = ?")
            parameters.append(value)
    return (" WHERE " + " AND ".join(clauses) if clauses else "", tuple(parameters))


def _top_values(
    connection: sqlite3.Connection,
    column: str,
    where: str,
    parameters: tuple[object, ...],
) -> tuple[dict[str, object], ...]:
    if where:
        clause = where + f" AND {column} IS NOT NULL AND trim({column}) != ''"
    else:
        clause = f" WHERE {column} IS NOT NULL AND trim({column}) != ''"
    rows = connection.execute(
        f"SELECT {column}, COUNT(*) AS total FROM events{clause} "
        "GROUP BY " + column + " ORDER BY total DESC, " + column + " LIMIT ?",
        (*parameters, _TOP_LIMIT),
    ).fetchall()
    return tuple({"label": str(row[0]), "count": int(row[1])} for row in rows)


def _bucket(start: str | None, end: str | None) -> tuple[str, str]:
    if start is not None and end is not None:
        span = parse_timestamp(end) - parse_timestamp(start)
        if span <= timedelta(hours=48):
            return "strftime('%Y-%m-%dT%H:00:00Z', occurred_at_utc)", "hour"
        if span > timedelta(days=366):
            return "strftime('%Y-%m', occurred_at_utc)", "month"
    return "strftime('%Y-%m-%d', occurred_at_utc)", "day"


def _scalar(
    connection: sqlite3.Connection,
    query: str,
    parameters: tuple[object, ...],
) -> object:
    return connection.execute(query, parameters).fetchone()[0]


def _percent(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if math.isfinite(number) and 0 <= number <= 100 else None
