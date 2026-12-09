"""Parameterized SQLite repositories for events, detections, alerts, and settings."""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
import json
import math
import re
import sqlite3
from typing import Any
from uuid import uuid4

from core.event_schema import NormalizedEvent, format_timestamp, parse_timestamp
from core.exceptions import DatabaseError
from database.db_manager import DatabaseManager
from detection.models import DetectionResult

_MAX_JSON_BYTES = 64 * 1024
_MAX_QUERY_LIMIT = 10_000
_SENSITIVE_KEY_PARTS = (
    "password", "passwd", "token", "secret", "credential", "authorization",
    "commandline", "cmdline", "fullcommand", "arguments",
)
_SECRET_VALUE = re.compile(
    r"(?i)\b(?:password|passwd|token|secret|authorization|api[_-]?key)"
    r"\s*[:=]\s*\S+|\bbearer\s+\S+"
)
_PROCESS_METADATA_KEYS = {
    "observation_kind", "creation_time_utc", "executable_path", "cpu_percent",
    "memory_percent", "memory_rss_bytes", "memory_available_bytes",
}


@contextmanager
def _connection(
    database: DatabaseManager, connection: sqlite3.Connection | None = None
) -> Iterator[sqlite3.Connection]:
    """Reuse a caller transaction when supplied, otherwise own one transaction."""
    if connection is not None:
        yield connection
    else:
        with database.connection() as owned:
            yield owned


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _json_value(value: object, path: str = "value") -> object:
    if isinstance(value, Mapping):
        output: dict[str, object] = {}
        for key, item in value.items():
            if not isinstance(key, str) or not key:
                raise DatabaseError(f"{path} contains an invalid metadata key.")
            normalized = "".join(character for character in key.casefold() if character.isalnum())
            if any(part in normalized for part in _SENSITIVE_KEY_PARTS):
                continue
            output[key] = _json_value(item, f"{path}.{key}")
        return output
    if isinstance(value, (tuple, list)):
        return [_json_value(item, path) for item in value]
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, str):
        if _SECRET_VALUE.search(value):
            raise DatabaseError(f"{path} contains credential-shaped content.")
        return value
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    if isinstance(value, datetime):
        return format_timestamp(value)
    raise DatabaseError(f"{path} is not safe JSON-compatible data.")


def _dump_json(value: object, *, field: str) -> str:
    try:
        payload = json.dumps(
            _json_value(value, field), sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise DatabaseError(f"{field} could not be serialized safely.") from exc
    if len(payload.encode("utf-8")) > _MAX_JSON_BYTES:
        raise DatabaseError(f"{field} exceeds the {_MAX_JSON_BYTES}-byte storage limit.")
    return payload


def _load_json(value: str, *, field: str) -> object:
    try:
        return json.loads(value)
    except (TypeError, json.JSONDecodeError) as exc:
        raise DatabaseError(f"Stored {field} JSON is invalid.") from exc


def _validated_limit(limit: int | None, default: int = 1000) -> int:
    selected = default if limit is None else limit
    if isinstance(selected, bool) or not isinstance(selected, int) or not 1 <= selected <= _MAX_QUERY_LIMIT:
        raise ValueError(f"limit must be an integer between 1 and {_MAX_QUERY_LIMIT}.")
    return selected


class BaseRepository:
    """Shares a DatabaseManager and transaction access."""

    def __init__(self, database: DatabaseManager) -> None:
        self.database = database

    def connection(self) -> Any:
        """Return an owned connection/transaction context manager."""
        return self.database.connection()


class EventRepository(BaseRepository):
    """Persist and query privacy-minimized NormalizedEvent records."""

    def __init__(self, database: DatabaseManager, *, clock: Any = None) -> None:
        super().__init__(database)
        self.clock = clock or _now

    def save(self, event: NormalizedEvent) -> bool:
        """Insert one event; return False for an identical previously stored event."""
        return self.save_many((event,)) == 1

    def save_many(self, events: Sequence[NormalizedEvent]) -> int:
        """Insert a bounded caller batch atomically, preserving idempotency."""
        inserted, _ = self.save_many_for_processing(events)
        return inserted

    def save_many_for_processing(
        self, events: Sequence[NormalizedEvent]
    ) -> tuple[int, tuple[NormalizedEvent, ...]]:
        """Persist a batch and return canonical stored events for rule evaluation.

        Windows log records can receive a fresh application UUID after restart.
        When the stable source record already exists, replay its persisted event
        identity so the engine can rebuild bounded correlation state without
        inserting or counting that source record twice.
        """
        if any(not isinstance(event, NormalizedEvent) for event in events):
            raise TypeError("EventRepository accepts only NormalizedEvent values.")
        inserted = 0
        canonical: list[NormalizedEvent] = []
        with self.database.connection() as connection:
            for event in events:
                was_inserted = self._save_one(event, connection)
                inserted += int(was_inserted)
                if was_inserted:
                    canonical.append(event)
                    continue
                row = connection.execute(
                    "SELECT * FROM events WHERE event_id = ?", (event.event_id,)
                ).fetchone()
                if row is None:
                    source_ref = event.metadata.get("source_record_id")
                    if isinstance(source_ref, str):
                        row = connection.execute(
                            "SELECT * FROM events WHERE source_name = ? AND source_event_ref = ?",
                            (event.source, source_ref),
                        ).fetchone()
                if row is None:
                    raise DatabaseError("A duplicate event could not be resolved to stored data.")
                canonical.append(_normalized_event_from_row(row))
        return inserted, tuple(canonical)

    def _save_one(self, event: NormalizedEvent, connection: sqlite3.Connection) -> bool:
        details = _json_value(event.to_dict()["metadata"], "event.metadata")
        details_json = _dump_json(details, field="event metadata")
        process_metadata = {
            key: value for key, value in details.items()
            if key in _PROCESS_METADATA_KEYS
        }
        process_metadata_json = _dump_json(process_metadata, field="process metadata")
        source_ref = details.get("source_record_id")
        if not isinstance(source_ref, str) or not source_ref.strip() or len(source_ref) > 256:
            source_ref = None
        outcome = None
        if event.status is not None:
            normalized_status = str(event.status).casefold()
            outcome = normalized_status if normalized_status in {"success", "failure"} else "unknown"
        created_at = format_timestamp(self.clock())
        source_type = event.source_type.value
        values = {
            "event_id": event.event_id,
            "schema_version": event.schema_version,
            "occurred_at_utc": format_timestamp(event.timestamp),
            "observed_at_utc": created_at,
            "source_type": source_type,
            "source_mode": source_type if source_type in {"REAL", "SIMULATED"} else None,
            "source_name": event.source,
            "event_type": event.event_type.value,
            "category": event.category.value,
            "action": event.event_type.value,
            "outcome": outcome,
            "event_status": str(event.status) if event.status is not None else None,
            "actor_ref": event.username,
            "host_label": event.hostname,
            "source_identifier": event.source_ip,
            "process_name": event.process_name,
            "process_id": event.process_id,
            "process_metadata_json": process_metadata_json,
            "description": event.description,
            "details_json": details_json,
            "source_event_ref": source_ref,
            "created_at_utc": created_at,
            "sensor_id": event.sensor_id,
            "destination_ip": event.destination_ip,
            "source_port": event.source_port,
            "destination_port": event.destination_port,
            "protocol": event.protocol,
            "parent_process_id": event.parent_process_id,
            "severity": event.severity,
            "correlation_id": event.correlation_id,
        }
        existing = connection.execute(
            "SELECT * FROM events WHERE event_id = ?", (event.event_id,)
        ).fetchone()
        if existing is not None:
            if _event_row_matches(existing, values):
                return False
            raise DatabaseError("An event ID already exists with different normalized content.")
        if source_ref is not None:
            source_existing = connection.execute(
                "SELECT * FROM events WHERE source_name = ? AND source_event_ref = ?",
                (event.source, source_ref),
            ).fetchone()
            if source_existing is not None:
                if _event_row_matches(source_existing, values, ignore_event_id=True):
                    return False
                raise DatabaseError(
                    "A stable source event reference already exists with different content."
                )
        columns = tuple(values)
        connection.execute(
            f"INSERT INTO events ({', '.join(columns)}) "
            f"VALUES ({', '.join('?' for _ in columns)})",
            tuple(values[column] for column in columns),
        )
        return True

    def get(self, event_id: str) -> dict[str, object] | None:
        with self.database.connection() as connection:
            row = connection.execute(
                "SELECT * FROM events WHERE event_id = ?", (event_id,)
            ).fetchone()
            return None if row is None else _event_dict(row)

    def list_events(
        self,
        *,
        source_type: str | None = None,
        event_type: str | None = None,
        username: str | None = None,
        search: str | None = None,
        start: datetime | str | None = None,
        end: datetime | str | None = None,
        limit: int | None = 1000,
        offset: int = 0,
        order: str = "asc",
    ) -> tuple[dict[str, object], ...]:
        selected_limit = _validated_limit(limit)
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer.")
        clauses: list[str] = []
        parameters: list[object] = []
        if source_type is not None:
            source_type = source_type.upper()
            if source_type not in {"REAL", "SIMULATED", "DATASET"}:
                raise ValueError("source_type must be REAL, SIMULATED, or DATASET.")
            clauses.append("source_type = ?")
            parameters.append(source_type)
        if event_type is not None:
            clauses.append("event_type = ?")
            parameters.append(event_type.upper())
        if username is not None:
            clauses.append("actor_ref = ?")
            parameters.append(username)
        if start is not None:
            clauses.append("occurred_at_utc >= ?")
            parameters.append(format_timestamp(parse_timestamp(start)))
        if end is not None:
            clauses.append("occurred_at_utc <= ?")
            parameters.append(format_timestamp(parse_timestamp(end)))
        if search is not None:
            if not isinstance(search, str) or len(search) > 256:
                raise ValueError("search must be text of at most 256 characters.")
            clauses.append(
                "(instr(lower(event_id), lower(?)) > 0 OR instr(lower(description), lower(?)) > 0 "
                "OR instr(lower(source_name), lower(?)) > 0 OR instr(lower(actor_ref), lower(?)) > 0 "
                "OR instr(lower(source_identifier), lower(?)) > 0)"
            )
            parameters.extend((search, search, search, search, search))
        if not isinstance(order, str) or order.casefold() not in {"asc", "desc"}:
            raise ValueError("order must be 'asc' or 'desc'.")
        direction = order.upper()
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.database.connection() as connection:
            rows = connection.execute(
                f"SELECT * FROM events{where} ORDER BY occurred_at_utc {direction}, event_id {direction} LIMIT ? OFFSET ?",
                (*parameters, selected_limit, offset),
            ).fetchall()
        return tuple(_event_dict(row) for row in rows)


def _event_row_matches(
    row: sqlite3.Row, values: Mapping[str, object], *, ignore_event_id: bool = False
) -> bool:
    for column, value in values.items():
        if column in {"observed_at_utc", "created_at_utc"}:
            continue
        if ignore_event_id and column == "event_id":
            continue
        if row[column] != value:
            return False
    return True


def _event_dict(row: sqlite3.Row) -> dict[str, object]:
    result = dict(row)
    # Keep the old UI key readable, while never collapsing DATASET into REAL/SIMULATED.
    result["source_mode"] = result.get("source_mode") or result.get("source_type")
    result["metadata"] = _load_json(str(result.pop("details_json")), field="event details")
    result["process_metadata"] = _load_json(
        str(result.pop("process_metadata_json")), field="process metadata"
    )
    return result


def _normalized_event_from_row(row: sqlite3.Row) -> NormalizedEvent:
    metadata = _load_json(str(row["details_json"]), field="event details")
    if not isinstance(metadata, dict):
        raise DatabaseError("Stored event metadata is not an object.")
    return NormalizedEvent.from_dict(
        {
            "event_id": row["event_id"],
            "schema_version": row["schema_version"],
            "timestamp_utc": row["occurred_at_utc"],
            "event_type": row["event_type"],
            "category": row["category"],
            "source": row["source_name"],
            "source_type": row["source_type"] if "source_type" in row.keys() else row["source_mode"],
            "hostname": row["host_label"],
            "username": row["actor_ref"],
            "source_ip": row["source_identifier"],
            "process_name": row["process_name"],
            "process_id": row["process_id"],
            "sensor_id": row["sensor_id"],
            "destination_ip": row["destination_ip"],
            "source_port": row["source_port"],
            "destination_port": row["destination_port"],
            "protocol": row["protocol"],
            "parent_process_id": row["parent_process_id"],
            "severity": row["severity"],
            "correlation_id": row["correlation_id"],
            "status": row["event_status"],
            "description": row["description"],
            "metadata": metadata,
        }
    )


class DetectionRepository(BaseRepository):
    """Persist DetectionResult rows and explicit evidence-event references."""

    def __init__(self, database: DatabaseManager, *, clock: Any = None) -> None:
        super().__init__(database)
        self.clock = clock or _now

    def save(
        self, result: DetectionResult, *, connection: sqlite3.Connection | None = None
    ) -> str:
        if not isinstance(result, DetectionResult):
            raise TypeError("DetectionRepository accepts only DetectionResult values.")
        _validate_free_text(result.detection_id, "detection ID", 128)
        _validate_free_text(result.incident_id, "incident ID", 128)
        _validate_free_text(result.rule_id, "rule ID", 128)
        _validate_free_text(result.rule_name, "rule name", 256)
        _validate_free_text(result.explanation, "detection explanation", 8192)
        _validate_free_text(result.recommended_action, "recommended action", 2000)
        with _connection(self.database, connection) as conn:
            ids = result.related_event_ids
            present_ids: set[str] = set()
            for offset in range(0, len(ids), 500):
                chunk = ids[offset : offset + 500]
                placeholders = ",".join("?" for _ in chunk)
                present_ids.update(
                    row[0]
                    for row in conn.execute(
                        f"SELECT event_id FROM events WHERE event_id IN ({placeholders})",
                        chunk,
                    ).fetchall()
                )
            if len(present_ids) != len(ids):
                raise DatabaseError("Detection result references an event that is not stored.")
            created_at = format_timestamp(self.clock())
            existing = conn.execute(
                "SELECT result_id FROM detection_results "
                "WHERE result_id = ? OR incident_id = ? "
                "ORDER BY CASE WHEN result_id = ? THEN 0 ELSE 1 END LIMIT 1",
                (result.detection_id, result.incident_id, result.detection_id),
            ).fetchone()
            persisted_id = str(existing["result_id"]) if existing is not None else result.detection_id
            values = (
                result.incident_id, result.rule_id, result.rule_name,
                format_timestamp(result.detected_at),
                format_timestamp(result.updated_at) if result.updated_at else None,
                result.source_type.value, result.severity.value,
                result.evidence_strength.value, result.explanation,
                result.recommended_action,
                _dump_json(result.source_names, field="detection source names"),
                _dump_json(result.evidence, field="detection evidence"), len(ids),
            )
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO detection_results (
                        result_id, incident_id, rule_id, rule_name, rule_version,
                        evaluated_at_utc, updated_at_utc, source_type, source_mode, matched, severity,
                        confidence, explanation, recommended_action, source_names_json,
                        evidence_json, related_event_count, created_at_utc
                    ) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        persisted_id, *values[:3], *values[3:5], values[5],
                        values[5] if values[5] in {"REAL", "SIMULATED"} else None,
                        *values[6:], created_at,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE detection_results SET
                        incident_id = ?, rule_id = ?, rule_name = ?, updated_at_utc = ?,
                        source_type = ?, source_mode = ?, matched = 1, severity = ?, confidence = ?,
                        explanation = ?, recommended_action = ?, source_names_json = ?,
                        evidence_json = ?, related_event_count = ? WHERE result_id = ?
                    """,
                    (
                        result.incident_id, result.rule_id, result.rule_name,
                        format_timestamp(result.updated_at) if result.updated_at else None,
                        result.source_type.value,
                        result.source_type.value if result.source_type.value in {"REAL", "SIMULATED"} else None,
                        result.severity.value,
                        result.evidence_strength.value, result.explanation,
                        result.recommended_action,
                        _dump_json(result.source_names, field="detection source names"),
                        _dump_json(result.evidence, field="detection evidence"),
                        len(ids), persisted_id,
                    ),
                )
            conn.execute(
                "DELETE FROM detection_result_events WHERE result_id = ?",
                (persisted_id,),
            )
            conn.executemany(
                "INSERT INTO detection_result_events (result_id, event_id) VALUES (?, ?)",
                ((persisted_id, event_id) for event_id in ids),
            )
            return persisted_id

    def get(self, detection_id: str) -> dict[str, object] | None:
        with self.database.connection() as connection:
            row = connection.execute(
                "SELECT * FROM detection_results WHERE result_id = ?", (detection_id,)
            ).fetchone()
            if row is None:
                return None
            return _detection_dict(connection, row)

    def list_results(
        self, *, limit: int = 500, offset: int = 0
    ) -> tuple[dict[str, object], ...]:
        selected_limit = _validated_limit(limit, default=500)
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer.")
        with self.database.connection() as connection:
            rows = connection.execute(
                "SELECT * FROM detection_results ORDER BY evaluated_at_utc DESC, result_id "
                "LIMIT ? OFFSET ?",
                (selected_limit, offset),
            ).fetchall()
            return tuple(_detection_dict(connection, row) for row in rows)


def _detection_dict(connection: sqlite3.Connection, row: sqlite3.Row) -> dict[str, object]:
    result = dict(row)
    result["source_mode"] = result.get("source_mode") or result.get("source_type")
    detection_id = str(result["result_id"])
    result["source_names"] = _load_json(result.pop("source_names_json"), field="source names")
    result["evidence"] = _load_json(result.pop("evidence_json"), field="detection evidence")
    result["related_event_ids"] = [
        item[0] for item in connection.execute(
            "SELECT event_id FROM detection_result_events WHERE result_id = ? ORDER BY event_id",
            (detection_id,),
        ).fetchall()
    ]
    return result


class AlertRepository(BaseRepository):
    """Store alert snapshots, related events, and append-only audit records."""

    def __init__(self, database: DatabaseManager, *, clock: Any = None) -> None:
        super().__init__(database)
        self.clock = clock or _now

    def create_or_update_from_result(
        self,
        result: DetectionResult,
        *,
        connection: sqlite3.Connection,
        persisted_result_id: str | None = None,
    ) -> dict[str, object]:
        result_id = persisted_result_id or result.detection_id
        row = connection.execute(
            "SELECT alert_id, status FROM alerts WHERE result_id = ?",
            (result_id,),
        ).fetchone()
        now = format_timestamp(self.clock())
        if row is None:
            alert_id = str(uuid4())
            connection.execute(
                """
                INSERT INTO alerts (
                    alert_id, result_id, detection_id, rule_id, title, description,
                    severity, confidence, source_type, source_mode, created_at_utc, status,
                    recommended_action
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'NEW', ?)
                """,
                (
                    alert_id, result_id, result_id, result.rule_id,
                    result.rule_name, result.explanation, result.severity.value,
                    result.evidence_strength.value, result.source_type.value,
                    result.source_type.value if result.source_type.value in {"REAL", "SIMULATED"} else None, now,
                    result.recommended_action,
                ),
            )
            connection.execute(
                "INSERT INTO audit_entries "
                "(audit_id, occurred_at_utc, action, alert_id, previous_state, new_state, "
                "explanation, target_type, target_id, details_json) "
                "VALUES (?, ?, 'ALERT_CREATED', ?, NULL, 'NEW', ?, 'alert', ?, '{}')",
                (str(uuid4()), now, alert_id, "Alert created from a detection result.", alert_id),
            )
        else:
            alert_id = str(row["alert_id"])
            connection.execute(
                """
                UPDATE alerts SET rule_id = ?, title = ?, description = ?, severity = ?,
                    confidence = ?, source_type = ?, source_mode = ?, updated_at_utc = ?,
                    recommended_action = ? WHERE alert_id = ?
                """,
                (
                    result.rule_id, result.rule_name, result.explanation,
                    result.severity.value, result.evidence_strength.value,
                    result.source_type.value,
                    result.source_type.value if result.source_type.value in {"REAL", "SIMULATED"} else None,
                    now, result.recommended_action, alert_id,
                ),
            )
            connection.execute("DELETE FROM alert_events WHERE alert_id = ?", (alert_id,))
        connection.executemany(
            "INSERT INTO alert_events (alert_id, event_id) VALUES (?, ?)",
            ((alert_id, event_id) for event_id in result.related_event_ids),
        )
        return self.get(alert_id, connection=connection)  # type: ignore[return-value]

    def get(
        self, alert_id: str, *, connection: sqlite3.Connection | None = None
    ) -> dict[str, object] | None:
        with _connection(self.database, connection) as conn:
            row = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            if row is None:
                return None
            record = dict(row)
            record["related_event_ids"] = [
                item[0] for item in conn.execute(
                    "SELECT event_id FROM alert_events WHERE alert_id = ? ORDER BY event_id",
                    (alert_id,),
                ).fetchall()
            ]
            return record

    def get_by_detection_id(self, detection_id: str) -> dict[str, object] | None:
        with self.database.connection() as connection:
            row = connection.execute(
                "SELECT alert_id FROM alerts WHERE detection_id = ?", (detection_id,)
            ).fetchone()
            return None if row is None else self.get(row["alert_id"], connection=connection)

    def list_alerts(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        start: datetime | str | None = None,
        end: datetime | str | None = None,
        search: str | None = None,
        source_type: str | None = None,
        limit: int | None = 1000,
        offset: int = 0,
    ) -> tuple[dict[str, object], ...]:
        selected_limit = _validated_limit(limit)
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer.")
        clauses: list[str] = []
        parameters: list[object] = []
        if severity is not None:
            normalized = severity.upper()
            if normalized not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                raise ValueError("severity is not a supported level.")
            clauses.append("severity = ?")
            parameters.append(normalized)
        if status is not None:
            normalized = status.upper()
            if normalized not in {"NEW", "ACKNOWLEDGED", "RESOLVED"}:
                raise ValueError("status must be NEW, ACKNOWLEDGED, or RESOLVED.")
            clauses.append("status = ?")
            parameters.append(normalized)
        if source_type is not None:
            normalized_source = source_type.upper()
            if normalized_source not in {"REAL", "SIMULATED", "DATASET"}:
                raise ValueError("source_type must be REAL, SIMULATED, or DATASET.")
            clauses.append("source_type = ?")
            parameters.append(normalized_source)
        if start is not None:
            clauses.append("created_at_utc >= ?")
            parameters.append(format_timestamp(parse_timestamp(start)))
        if end is not None:
            clauses.append("created_at_utc <= ?")
            parameters.append(format_timestamp(parse_timestamp(end)))
        if search is not None:
            if not isinstance(search, str) or len(search) > 256:
                raise ValueError("search must be text of at most 256 characters.")
            clauses.append(
                "(instr(lower(title), lower(?)) > 0 OR instr(lower(description), lower(?)) > 0 "
                "OR instr(lower(rule_id), lower(?)) > 0)"
            )
            parameters.extend((search, search, search))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.database.connection() as connection:
            rows = connection.execute(
                f"SELECT * FROM alerts{where} ORDER BY created_at_utc DESC, alert_id LIMIT ? OFFSET ?",
                (*parameters, selected_limit, offset),
            ).fetchall()
            return tuple(
                self.get(row["alert_id"], connection=connection)  # type: ignore[misc]
                for row in rows
            )

    def transition(
        self,
        alert_id: str,
        *,
        target: str,
        action: str,
        explanation: str,
        resolution_note: str | None = None,
    ) -> dict[str, object]:
        """Apply one state transition and its audit row in a single transaction."""
        safe_explanation = _validate_free_text(explanation, "explanation", 2000)
        safe_note = None if resolution_note is None else _validate_free_text(
            resolution_note, "resolution note", 2000
        )
        with self.database.connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            current = self.get(alert_id, connection=connection)
            if current is None:
                raise KeyError(f"Alert {alert_id!r} does not exist.")
            previous = str(current["status"])
            if previous == target:
                return current
            allowed = {
                ("NEW", "ACKNOWLEDGED"), ("NEW", "RESOLVED"),
                ("ACKNOWLEDGED", "RESOLVED"), ("RESOLVED", "NEW"),
            }
            if (previous, target) not in allowed:
                raise ValueError(f"Alert cannot transition from {previous} to {target}.")
            now = format_timestamp(self.clock())
            acknowledged_at = now if target == "ACKNOWLEDGED" else None
            resolved_at = now if target == "RESOLVED" else None
            note_value = safe_note if target == "RESOLVED" else None
            connection.execute(
                "UPDATE alerts SET status = ?, updated_at_utc = ?, acknowledged_at_utc = ?, "
                "resolved_at_utc = ?, resolution_note = ? WHERE alert_id = ? AND status = ?",
                (target, now, acknowledged_at, resolved_at, note_value, alert_id, previous),
            )
            connection.execute(
                "INSERT INTO audit_entries "
                "(audit_id, occurred_at_utc, action, alert_id, previous_state, new_state, "
                "explanation, target_type, target_id, details_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 'alert', ?, '{}')",
                (str(uuid4()), now, action, alert_id, previous, target, safe_explanation, alert_id),
            )
            return self.get(alert_id, connection=connection)  # type: ignore[return-value]


class AuditRepository(BaseRepository):
    """Read audit history; audit rows are append-only from this repository."""

    def record(
        self,
        *,
        action: str,
        target_type: str,
        target_id: str,
        explanation: str,
        previous_state: str | None = None,
        new_state: str | None = None,
        details: Mapping[str, object] | None = None,
        connection: sqlite3.Connection | None = None,
    ) -> str:
        """Append a generic settings/rule audit record in the caller transaction."""
        safe_action = _validate_free_text(action, "audit action", 128)
        safe_target_type = _validate_free_text(target_type, "audit target type", 64)
        safe_target_id = _validate_free_text(target_id, "audit target ID", 128)
        safe_explanation = _validate_free_text(explanation, "audit explanation", 2000)
        safe_previous = None if previous_state is None else _validate_free_text(
            previous_state, "previous state", 2000
        )
        safe_new = None if new_state is None else _validate_free_text(
            new_state, "new state", 2000
        )
        details_json = _dump_json(details or {}, field="audit details")
        audit_id = str(uuid4())
        with _connection(self.database, connection) as conn:
            conn.execute(
                "INSERT INTO audit_entries (audit_id, occurred_at_utc, action, alert_id, "
                "previous_state, new_state, explanation, target_type, target_id, details_json) "
                "VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?)",
                (
                    audit_id, format_timestamp(_now()), safe_action, safe_previous,
                    safe_new, safe_explanation, safe_target_type, safe_target_id, details_json,
                ),
            )
        return audit_id

    def list_for_alert(self, alert_id: str, *, limit: int | None = 1000) -> tuple[dict[str, object], ...]:
        selected_limit = _validated_limit(limit)
        with self.database.connection() as connection:
            rows = connection.execute(
                "SELECT * FROM audit_entries WHERE alert_id = ? "
                "ORDER BY occurred_at_utc, rowid LIMIT ?",
                (alert_id, selected_limit),
            ).fetchall()
        return tuple(dict(row) for row in rows)


class SettingsRepository(BaseRepository):
    """Persist JSON-safe application preferences and retention settings."""

    def __init__(self, database: DatabaseManager, *, clock: Any = None) -> None:
        super().__init__(database)
        self.clock = clock or _now

    def set(self, key: str, value: object) -> None:
        self.set_many({key: value})

    def set_many(
        self,
        values: Mapping[str, object],
        *,
        connection: sqlite3.Connection | None = None,
    ) -> None:
        """Validate and write related preferences in one transaction."""
        if not isinstance(values, Mapping) or not values:
            raise ValueError("values must be a non-empty mapping of settings.")
        encoded: list[tuple[str, str]] = []
        for key, value in values.items():
            if not isinstance(key, str) or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,127}", key):
                raise ValueError("setting key must be a short identifier.")
            normalized_key = "".join(character for character in key.casefold() if character.isalnum())
            if any(part in normalized_key for part in _SENSITIVE_KEY_PARTS):
                raise ValueError("setting key must not identify credentials or command content.")
            encoded.append((key, _dump_json(value, field="application setting")))
        timestamp = format_timestamp(self.clock())
        with _connection(self.database, connection) as conn:
            conn.executemany(
                "INSERT INTO application_settings (setting_key, value_json, updated_at_utc) "
                "VALUES (?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET "
                "value_json = excluded.value_json, updated_at_utc = excluded.updated_at_utc",
                ((key, value_json, timestamp) for key, value_json in encoded),
            )

    def get(self, key: str, default: object = None) -> object:
        with self.database.connection() as connection:
            row = connection.execute(
                "SELECT value_json FROM application_settings WHERE setting_key = ?", (key,)
            ).fetchone()
        return default if row is None else _load_json(row[0], field="application setting")

    def all(self) -> dict[str, object]:
        with self.database.connection() as connection:
            rows = connection.execute(
                "SELECT setting_key, value_json FROM application_settings ORDER BY setting_key"
            ).fetchall()
        return {row[0]: _load_json(row[1], field="application setting") for row in rows}


class RuleConfigRepository(BaseRepository):
    """Store validated, non-executable configuration snapshots for rule IDs."""

    def __init__(self, database: DatabaseManager, *, clock: Any = None) -> None:
        super().__init__(database)
        self.clock = clock or _now

    def set(
        self,
        rule_id: str,
        *,
        enabled: bool,
        version: int,
        parameters: Mapping[str, object],
        connection: sqlite3.Connection | None = None,
    ) -> None:
        if not isinstance(rule_id, str) or not rule_id.strip() or len(rule_id) > 128:
            raise ValueError("rule_id must be non-empty text of at most 128 characters.")
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be boolean.")
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise ValueError("version must be a positive integer.")
        parameters_json = _dump_json(parameters, field="rule parameters")
        with _connection(self.database, connection) as conn:
            conn.execute(
                "INSERT INTO rule_configs (rule_id, enabled, version, parameters_json, updated_at_utc) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT(rule_id) DO UPDATE SET "
                "enabled = excluded.enabled, version = excluded.version, "
                "parameters_json = excluded.parameters_json, updated_at_utc = excluded.updated_at_utc",
                (rule_id.strip(), int(enabled), version, parameters_json, format_timestamp(self.clock())),
            )

    def get(self, rule_id: str) -> dict[str, object] | None:
        with self.database.connection() as connection:
            row = connection.execute("SELECT * FROM rule_configs WHERE rule_id = ?", (rule_id,)).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["enabled"] = bool(result["enabled"])
        result["parameters"] = _load_json(result.pop("parameters_json"), field="rule parameters")
        return result


@dataclass(frozen=True, slots=True)
class RetentionReport:
    enabled: bool
    cutoff_utc: str | None
    events_deleted: int = 0
    detections_deleted: int = 0
    alerts_deleted: int = 0


class RetentionService(BaseRepository):
    """Apply deletion only when explicitly invoked and the stored policy is enabled."""

    def __init__(self, database: DatabaseManager, *, clock: Any = None) -> None:
        super().__init__(database)
        self.clock = clock or _now

    def set_policy(self, *, enabled: bool, retention_days: int) -> None:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be boolean.")
        if isinstance(retention_days, bool) or not isinstance(retention_days, int) or retention_days < 1:
            raise ValueError("retention_days must be a positive integer.")
        settings = SettingsRepository(self.database, clock=self.clock)
        settings.set("retention.enabled", enabled)
        settings.set("retention.days", retention_days)

    def apply_configured_policy(self) -> RetentionReport:
        settings = SettingsRepository(self.database, clock=self.clock)
        enabled = settings.get("retention.enabled", False)
        days = settings.get("retention.days", 30)
        if not isinstance(enabled, bool):
            raise DatabaseError("Stored retention.enabled setting must be boolean.")
        if isinstance(days, bool) or not isinstance(days, int) or days < 1:
            raise DatabaseError("Stored retention.days setting must be a positive integer.")
        if not enabled:
            return RetentionReport(enabled=False, cutoff_utc=None)
        cutoff = self.clock().astimezone(timezone.utc) - timedelta(days=days)
        cutoff_text = format_timestamp(cutoff)
        with self.database.connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            alert_cursor = connection.execute(
                "DELETE FROM alerts WHERE result_id IN ("
                "SELECT DISTINCT dr.result_id FROM detection_results dr "
                "LEFT JOIN detection_result_events dre ON dre.result_id = dr.result_id "
                "LEFT JOIN events e ON e.event_id = dre.event_id "
                "WHERE dr.evaluated_at_utc < ? OR e.occurred_at_utc < ?) ",
                (cutoff_text, cutoff_text),
            )
            detection_cursor = connection.execute(
                "DELETE FROM detection_results WHERE evaluated_at_utc < ? OR result_id IN ("
                "SELECT dre.result_id FROM detection_result_events dre "
                "JOIN events e ON e.event_id = dre.event_id WHERE e.occurred_at_utc < ?)",
                (cutoff_text, cutoff_text),
            )
            event_cursor = connection.execute(
                "DELETE FROM events WHERE occurred_at_utc < ?", (cutoff_text,)
            )
            connection.execute(
                "INSERT INTO application_settings (setting_key, value_json, updated_at_utc) "
                "VALUES ('retention.last_run_utc', ?, ?) ON CONFLICT(setting_key) DO UPDATE SET "
                "value_json = excluded.value_json, updated_at_utc = excluded.updated_at_utc",
                (_dump_json(cutoff_text, field="retention timestamp"), format_timestamp(self.clock())),
            )
            return RetentionReport(
                enabled=True, cutoff_utc=cutoff_text, events_deleted=event_cursor.rowcount,
                detections_deleted=detection_cursor.rowcount, alerts_deleted=alert_cursor.rowcount,
            )


def _validate_free_text(value: str, field: str, max_length: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be text.")
    normalized = value.strip()
    if not normalized or len(normalized) > max_length:
        raise ValueError(f"{field} must contain 1 to {max_length} characters.")
    if _SECRET_VALUE.search(normalized):
        raise ValueError(f"{field} must not contain authentication secrets.")
    return normalized
