"""Versioned SQLite schema, transaction, and connection management."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
from datetime import datetime, timezone
from uuid import uuid4

from core.exceptions import DatabaseError

SCHEMA_VERSION = 2
_DATABASE_TIMEOUT_SECONDS = 5.0


class DatabaseManager:
    """Open short-lived SQLite connections and apply forward-only migrations.

    No connection is retained on the manager. Each context is one transaction,
    enables foreign keys, commits on success, rolls back on failure, and closes.
    """

    def __init__(self, database_path: Path | str) -> None:
        self.database_path = Path(database_path)

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a configured transaction or raise a useful DatabaseError."""
        connection: sqlite3.Connection | None = None
        try:
            self.database_path.parent.mkdir(parents=True, exist_ok=True)
            connection = sqlite3.connect(
                self.database_path,
                timeout=_DATABASE_TIMEOUT_SECONDS,
            )
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA busy_timeout = 5000")
            yield connection
            connection.commit()
        except DatabaseError:
            if connection is not None:
                connection.rollback()
            raise
        except sqlite3.Error as exc:
            if connection is not None:
                connection.rollback()
            raise DatabaseError(_friendly_database_error(exc)) from exc
        except OSError as exc:
            if connection is not None:
                connection.rollback()
            raise DatabaseError(
                "The database location is unavailable or cannot be written. "
                "Existing data was not deleted or reset."
            ) from exc
        except BaseException:
            if connection is not None:
                connection.rollback()
            raise
        finally:
            if connection is not None:
                connection.close()

    def initialize(self) -> None:
        """Apply pending migrations without replacing existing database data."""
        existed = self.database_path.exists() and self.database_path.stat().st_size > 0
        with self.connection() as connection:
            connection.execute("PRAGMA foreign_keys = OFF")
            backup_created = False
            marker_exists = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_version'"
            ).fetchone() is not None
            if not marker_exists and existed:
                # A non-empty legacy database without a marker still gets a true
                # pre-change snapshot before we create the marker table.
                _create_verified_backup(connection, self.database_path)
                backup_created = True
            version_rows = (
                connection.execute("SELECT version FROM schema_version").fetchall()
                if marker_exists
                else []
            )
            if len(version_rows) > 1:
                raise DatabaseError(
                    "Database schema version marker is ambiguous; no data was changed."
                )
            version = int(version_rows[0]["version"]) if version_rows else 0
            if version < 0:
                raise DatabaseError("Database schema version is invalid.")
            if version > SCHEMA_VERSION:
                raise DatabaseError(
                    "Database schema is newer than this application; no data was changed."
                )
            if version < SCHEMA_VERSION:
                if existed and not backup_created:
                    _create_verified_backup(connection, self.database_path)
                # SQLite only changes foreign-key enforcement outside a transaction.
                connection.execute("BEGIN IMMEDIATE")
                if not version_rows:
                    connection.execute(
                        "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)"
                    )
                    connection.execute(
                        "INSERT INTO schema_version (version) VALUES (?)", (version,)
                    )
                while version < SCHEMA_VERSION:
                    if version == 0:
                        _migrate_0_to_1(connection)
                        version = 1
                        connection.execute(
                            "UPDATE schema_version SET version = ?", (version,)
                        )
                    elif version == 1:
                        _migrate_1_to_2(connection)
                        version = 2
                        connection.execute(
                            "UPDATE schema_version SET version = ?", (version,)
                        )
                    else:  # pragma: no cover - defensive for future migration additions
                        raise DatabaseError(f"No migration is available from schema {version}.")
                foreign_key_issues = connection.execute("PRAGMA foreign_key_check").fetchall()
                if foreign_key_issues:
                    raise DatabaseError(
                        "Database migration found broken record links; the migration was rolled back."
                    )
                connection.commit()
            connection.execute("PRAGMA foreign_keys = ON")

            check = connection.execute("PRAGMA quick_check").fetchone()
            if check is None or check[0] != "ok":
                raise DatabaseError(
                    "SQLite reported database corruption; no data was deleted or reset."
                )

    def integrity_check(self) -> str:
        """Return SQLite's quick integrity status or a clear database error."""
        with self.connection() as connection:
            rows = connection.execute("PRAGMA quick_check").fetchall()
            result = "; ".join(str(row[0]) for row in rows)
            if result != "ok":
                raise DatabaseError(
                    "SQLite reported database corruption; no data was deleted or reset."
                )
            return result

    def close(self) -> None:
        """Compatibility hook; connections are already closed per transaction."""


def _friendly_database_error(exc: sqlite3.Error) -> str:
    message = str(exc).casefold()
    if any(token in message for token in ("malformed", "not a database", "corrupt")):
        return (
            "SQLite database is corrupt or invalid; no data was deleted or reset. "
            "Restore a known-good backup or select another database path."
        )
    if "unable to open" in message or "readonly" in message or "permission" in message:
        return (
            "SQLite database is unavailable or not writable. Check the database path "
            "and folder permissions; existing data was not deleted or reset."
        )
    return "SQLite operation failed; the transaction was rolled back."


def _migrate_0_to_1(connection: sqlite3.Connection) -> None:
    """Create domain tables and indexes; IF NOT EXISTS preserves existing rows."""
    statements = (
        """
        CREATE TABLE IF NOT EXISTS events (
            event_id TEXT PRIMARY KEY,
            schema_version INTEGER NOT NULL,
            occurred_at_utc TEXT NOT NULL,
            observed_at_utc TEXT NOT NULL,
            source_mode TEXT NOT NULL CHECK (source_mode IN ('REAL', 'SIMULATED')),
            source_name TEXT NOT NULL,
            event_type TEXT NOT NULL,
            category TEXT NOT NULL,
            action TEXT NOT NULL,
            outcome TEXT CHECK (outcome IN ('success', 'failure', 'unknown') OR outcome IS NULL),
            event_status TEXT,
            actor_ref TEXT,
            host_label TEXT,
            source_identifier TEXT,
            process_name TEXT,
            process_id INTEGER,
            process_metadata_json TEXT NOT NULL DEFAULT '{}',
            description TEXT NOT NULL,
            details_json TEXT NOT NULL,
            source_event_ref TEXT,
            created_at_utc TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS detection_results (
            result_id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL UNIQUE,
            rule_id TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            rule_version INTEGER NOT NULL DEFAULT 1,
            evaluated_at_utc TEXT NOT NULL,
            updated_at_utc TEXT,
            source_mode TEXT NOT NULL CHECK (source_mode IN ('REAL', 'SIMULATED')),
            matched INTEGER NOT NULL CHECK (matched IN (0, 1)),
            severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
            confidence TEXT NOT NULL,
            explanation TEXT NOT NULL,
            recommended_action TEXT NOT NULL,
            source_names_json TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            related_event_count INTEGER NOT NULL CHECK (related_event_count >= 0),
            created_at_utc TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS detection_result_events (
            result_id TEXT NOT NULL REFERENCES detection_results(result_id) ON DELETE CASCADE,
            event_id TEXT NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,
            PRIMARY KEY (result_id, event_id)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY,
            result_id TEXT NOT NULL UNIQUE REFERENCES detection_results(result_id) ON DELETE CASCADE,
            detection_id TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
            confidence TEXT NOT NULL,
            source_mode TEXT NOT NULL CHECK (source_mode IN ('REAL', 'SIMULATED')),
            created_at_utc TEXT NOT NULL,
            updated_at_utc TEXT,
            status TEXT NOT NULL CHECK (status IN ('NEW', 'ACKNOWLEDGED', 'RESOLVED')),
            recommended_action TEXT NOT NULL,
            acknowledged_at_utc TEXT,
            resolved_at_utc TEXT,
            resolution_note TEXT
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS alert_events (
            alert_id TEXT NOT NULL REFERENCES alerts(alert_id) ON DELETE CASCADE,
            event_id TEXT NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,
            PRIMARY KEY (alert_id, event_id)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS audit_entries (
            audit_id TEXT PRIMARY KEY,
            occurred_at_utc TEXT NOT NULL,
            action TEXT NOT NULL,
            alert_id TEXT,
            previous_state TEXT,
            new_state TEXT,
            explanation TEXT NOT NULL,
            target_type TEXT NOT NULL,
            target_id TEXT NOT NULL,
            details_json TEXT NOT NULL DEFAULT '{}'
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS application_settings (
            setting_key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS rule_configs (
            rule_id TEXT PRIMARY KEY,
            enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
            version INTEGER NOT NULL,
            parameters_json TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_events_time ON events(occurred_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_events_source_time ON events(source_mode, occurred_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_events_category_action_time ON events(category, action, occurred_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_events_outcome_time ON events(outcome, occurred_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_events_username_time ON events(actor_ref, occurred_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_events_source_identifier_time ON events(source_identifier, occurred_at_utc)",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_events_source_ref ON events(source_name, source_event_ref) WHERE source_event_ref IS NOT NULL",
        "CREATE INDEX IF NOT EXISTS idx_results_rule_time ON detection_results(rule_id, evaluated_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_results_source_match_time ON detection_results(source_mode, matched, evaluated_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_alerts_status_time ON alerts(status, created_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_alerts_severity_time ON alerts(severity, created_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_audit_target_time ON audit_entries(target_type, target_id, occurred_at_utc)",
    )
    for statement in statements:
        connection.execute(statement)

    now = "1970-01-01T00:00:00.000000Z"
    defaults = {
        "retention.enabled": False,
        "retention.days": 30,
        "theme.mode": "System",
        "theme.color": "blue",
        "simulation.mode_default": True,
    }
    for key, value in defaults.items():
        connection.execute(
            "INSERT OR IGNORE INTO application_settings "
            "(setting_key, value_json, updated_at_utc) VALUES (?, ?, ?)",
            (key, json.dumps(value), now),
        )


def _create_verified_backup(connection: sqlite3.Connection, database_path: Path) -> Path:
    """Create and verify a non-overwriting SQLite backup beside the database."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_path = database_path.with_name(
        f"{database_path.name}.pre-v2-{stamp}-{uuid4().hex[:8]}.bak"
    )
    destination: sqlite3.Connection | None = None
    try:
        destination = sqlite3.connect(backup_path)
        connection.backup(destination)
        destination.commit()
        result = destination.execute("PRAGMA quick_check").fetchone()
        if result is None or result[0] != "ok":
            raise DatabaseError(
                "Could not verify the pre-migration database backup; migration was stopped."
            )
    except (OSError, sqlite3.Error) as exc:
        raise DatabaseError(
            "Could not create a verified pre-migration database backup; migration was stopped."
        ) from exc
    finally:
        if destination is not None:
            destination.close()
    return backup_path


def _migrate_1_to_2(connection: sqlite3.Connection) -> None:
    """Add v3 event provenance and optional fields without losing v1 records."""
    event_count = int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])
    result_count = int(connection.execute("SELECT COUNT(*) FROM detection_results").fetchone()[0])
    alert_count = int(connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
    connection.execute(
        """
        CREATE TABLE events_v2 (
            event_id TEXT PRIMARY KEY,
            schema_version INTEGER NOT NULL,
            occurred_at_utc TEXT NOT NULL,
            observed_at_utc TEXT NOT NULL,
            source_type TEXT NOT NULL CHECK (source_type IN ('REAL', 'SIMULATED', 'DATASET')),
            source_mode TEXT CHECK (source_mode IN ('REAL', 'SIMULATED') OR source_mode IS NULL),
            source_name TEXT NOT NULL,
            event_type TEXT NOT NULL,
            category TEXT NOT NULL,
            action TEXT NOT NULL,
            outcome TEXT CHECK (outcome IN ('success', 'failure', 'unknown') OR outcome IS NULL),
            event_status TEXT,
            actor_ref TEXT,
            host_label TEXT,
            source_identifier TEXT,
            process_name TEXT,
            process_id INTEGER,
            process_metadata_json TEXT NOT NULL DEFAULT '{}',
            description TEXT NOT NULL,
            details_json TEXT NOT NULL,
            source_event_ref TEXT,
            created_at_utc TEXT NOT NULL,
            sensor_id TEXT,
            destination_ip TEXT,
            source_port INTEGER CHECK (source_port BETWEEN 1 AND 65535 OR source_port IS NULL),
            destination_port INTEGER CHECK (destination_port BETWEEN 1 AND 65535 OR destination_port IS NULL),
            protocol TEXT CHECK (protocol IN ('TCP', 'UDP', 'ICMP', 'OTHER') OR protocol IS NULL),
            parent_process_id INTEGER,
            severity TEXT,
            correlation_id TEXT
        )
        """
    )
    connection.execute(
        """INSERT INTO events_v2 (
            event_id, schema_version, occurred_at_utc, observed_at_utc, source_type, source_mode,
            source_name, event_type, category, action, outcome, event_status, actor_ref, host_label,
            source_identifier, process_name, process_id, process_metadata_json, description,
            details_json, source_event_ref, created_at_utc
        ) SELECT event_id, schema_version, occurred_at_utc, observed_at_utc, source_mode, source_mode,
            source_name, event_type, category, action, outcome, event_status, actor_ref, host_label,
            source_identifier, process_name, process_id, process_metadata_json, description,
            details_json, source_event_ref, created_at_utc FROM events"""
    )
    connection.execute("DROP TABLE events")
    connection.execute("ALTER TABLE events_v2 RENAME TO events")
    # The compatibility reader accepts v2 wire payloads, while migrated DB rows
    # now declare the canonical persisted contract that the v2 schema provides.
    connection.execute("UPDATE events SET schema_version = 3 WHERE schema_version = 2")

    connection.execute(
        """
        CREATE TABLE detection_results_v2 (
            result_id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL UNIQUE,
            rule_id TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            rule_version INTEGER NOT NULL DEFAULT 1,
            evaluated_at_utc TEXT NOT NULL,
            updated_at_utc TEXT,
            source_type TEXT NOT NULL CHECK (source_type IN ('REAL', 'SIMULATED', 'DATASET')),
            source_mode TEXT CHECK (source_mode IN ('REAL', 'SIMULATED') OR source_mode IS NULL),
            matched INTEGER NOT NULL CHECK (matched IN (0, 1)),
            severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
            confidence TEXT NOT NULL,
            explanation TEXT NOT NULL,
            recommended_action TEXT NOT NULL,
            source_names_json TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            related_event_count INTEGER NOT NULL CHECK (related_event_count >= 0),
            created_at_utc TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """INSERT INTO detection_results_v2 (
            result_id, incident_id, rule_id, rule_name, rule_version, evaluated_at_utc,
            updated_at_utc, source_type, source_mode, matched, severity, confidence,
            explanation, recommended_action, source_names_json, evidence_json,
            related_event_count, created_at_utc
        ) SELECT result_id, incident_id, rule_id, rule_name, rule_version, evaluated_at_utc,
            updated_at_utc, source_mode, source_mode, matched, severity, confidence,
            explanation, recommended_action, source_names_json, evidence_json,
            related_event_count, created_at_utc FROM detection_results"""
    )
    connection.execute("DROP TABLE detection_results")
    connection.execute("ALTER TABLE detection_results_v2 RENAME TO detection_results")

    connection.execute(
        """
        CREATE TABLE alerts_v2 (
            alert_id TEXT PRIMARY KEY,
            result_id TEXT NOT NULL UNIQUE REFERENCES detection_results(result_id) ON DELETE CASCADE,
            detection_id TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
            confidence TEXT NOT NULL,
            source_type TEXT NOT NULL CHECK (source_type IN ('REAL', 'SIMULATED', 'DATASET')),
            source_mode TEXT CHECK (source_mode IN ('REAL', 'SIMULATED') OR source_mode IS NULL),
            created_at_utc TEXT NOT NULL,
            updated_at_utc TEXT,
            status TEXT NOT NULL CHECK (status IN ('NEW', 'ACKNOWLEDGED', 'RESOLVED')),
            recommended_action TEXT NOT NULL,
            acknowledged_at_utc TEXT,
            resolved_at_utc TEXT,
            resolution_note TEXT
        )
        """
    )
    connection.execute(
        """INSERT INTO alerts_v2 (
            alert_id, result_id, detection_id, rule_id, title, description, severity,
            confidence, source_type, source_mode, created_at_utc, updated_at_utc, status,
            recommended_action, acknowledged_at_utc, resolved_at_utc, resolution_note
        ) SELECT alert_id, result_id, detection_id, rule_id, title, description, severity,
            confidence, source_mode, source_mode, created_at_utc, updated_at_utc, status,
            recommended_action, acknowledged_at_utc, resolved_at_utc, resolution_note FROM alerts"""
    )
    connection.execute("DROP TABLE alerts")
    connection.execute("ALTER TABLE alerts_v2 RENAME TO alerts")

    if int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]) != event_count:
        raise DatabaseError("Event row count changed during migration; migration was rolled back.")
    if int(connection.execute("SELECT COUNT(*) FROM detection_results").fetchone()[0]) != result_count:
        raise DatabaseError("Detection row count changed during migration; migration was rolled back.")
    if int(connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]) != alert_count:
        raise DatabaseError("Alert row count changed during migration; migration was rolled back.")

    indexes = (
        "CREATE INDEX IF NOT EXISTS idx_events_time ON events(occurred_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_events_source_time ON events(source_type, occurred_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_events_category_action_time ON events(category, action, occurred_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_events_outcome_time ON events(outcome, occurred_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_events_username_time ON events(actor_ref, occurred_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_events_source_identifier_time ON events(source_identifier, occurred_at_utc)",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_events_source_ref ON events(source_name, source_event_ref) WHERE source_event_ref IS NOT NULL",
        "CREATE INDEX IF NOT EXISTS idx_events_event_type_time ON events(event_type, occurred_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_events_correlation_id ON events(correlation_id)",
        "CREATE INDEX IF NOT EXISTS idx_results_rule_time ON detection_results(rule_id, evaluated_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_results_source_match_time ON detection_results(source_type, matched, evaluated_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_alerts_status_time ON alerts(status, created_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_alerts_severity_time ON alerts(severity, created_at_utc)",
        "CREATE INDEX IF NOT EXISTS idx_audit_target_time ON audit_entries(target_type, target_id, occurred_at_utc)",
    )
    for statement in indexes:
        connection.execute(statement)
