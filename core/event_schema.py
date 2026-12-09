"""Normalized, immutable event contract used by all collection sources.

The schema is intentionally independent of Windows APIs and detection rules.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
import ipaddress
import json
import math
import re
from types import MappingProxyType
from typing import Any
from uuid import uuid4

from core.exceptions import EventValidationError

SCHEMA_VERSION = 3


class EventType(StrEnum):
    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAILURE = "LOGIN_FAILURE"
    LOGOUT = "LOGOUT"
    PROCESS_START = "PROCESS_START"
    PROCESS_STOP = "PROCESS_STOP"
    RESOURCE_UPDATE = "RESOURCE_UPDATE"
    SYSTEM_WARNING = "SYSTEM_WARNING"
    SIMULATION_MARKER = "SIMULATION_MARKER"


class EventCategory(StrEnum):
    AUTHENTICATION = "authentication"
    PROCESS = "process"
    RESOURCE = "resource"
    SYSTEM = "system"
    SIMULATION = "simulation"
    NETWORK = "network"


class SourceType(StrEnum):
    REAL = "REAL"
    SIMULATED = "SIMULATED"
    DATASET = "DATASET"


class EventSource(StrEnum):
    WINDOWS_SECURITY_LOG = "windows_security_log"
    PSUTIL = "psutil"
    SIMULATOR = "simulation"


class EventStatus(StrEnum):
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    INFO = "INFO"
    WARNING = "WARNING"
    ANOMALY = "ANOMALY"
    STARTED = "STARTED"
    STOPPED = "STOPPED"


_EVENT_CATEGORIES = {
    EventType.LOGIN_SUCCESS: EventCategory.AUTHENTICATION,
    EventType.LOGIN_FAILURE: EventCategory.AUTHENTICATION,
    EventType.LOGOUT: EventCategory.AUTHENTICATION,
    EventType.PROCESS_START: EventCategory.PROCESS,
    EventType.PROCESS_STOP: EventCategory.PROCESS,
    EventType.RESOURCE_UPDATE: EventCategory.RESOURCE,
    EventType.SYSTEM_WARNING: EventCategory.SYSTEM,
    EventType.SIMULATION_MARKER: EventCategory.SIMULATION,
}
_SECRET_KEY_PARTS = (
    "password",
    "passwd",
    "token",
    "secret",
    "credential",
    "authorization",
    "apikey",
    "privatekey",
)
_SECRET_VALUE_PATTERN = re.compile(
    r"(?i)\b(?:password|passwd|token|secret|authorization|api[_-]?key)"
    r"\s*[:=]\s*\S+|\bbearer\s+\S+"
)
_EVENT_FIELDS = {
    "event_id",
    "schema_version",
    "timestamp",
    "timestamp_utc",
    "event_type",
    "category",
    "source",
    "source_type",
    "hostname",
    "username",
    "source_ip",
    "process_name",
    "process_id",
    "sensor_id",
    "destination_ip",
    "source_port",
    "destination_port",
    "protocol",
    "parent_process_id",
    "severity",
    "correlation_id",
    "source_mode",
    "status",
    "description",
    "metadata",
}


def _coerce_enum(enum_type: type[StrEnum], value: object, field_name: str) -> StrEnum:
    if isinstance(value, enum_type):
        return value
    if isinstance(value, str):
        candidate = value.strip()
        for member in enum_type:
            if candidate.casefold() in {member.name.casefold(), member.value.casefold()}:
                return member
    raise EventValidationError(f"{field_name} must be a supported {enum_type.__name__}.")


def parse_timestamp(value: datetime | str) -> datetime:
    """Parse an ISO-8601 timestamp and normalize it to UTC.

    Naive timestamps are rejected so local time is never guessed.
    """
    if isinstance(value, str):
        candidate = value.strip()
        if candidate.endswith(("Z", "z")):
            candidate = candidate[:-1] + "+00:00"
        try:
            value = datetime.fromisoformat(candidate)
        except ValueError as exc:
            raise EventValidationError("timestamp must be valid ISO-8601.") from exc
    if not isinstance(value, datetime):
        raise EventValidationError("timestamp must be a timezone-aware datetime.")
    if value.tzinfo is None or value.utcoffset() is None:
        raise EventValidationError("timestamp must include a timezone.")
    return value.astimezone(timezone.utc)


def format_timestamp(value: datetime) -> str:
    """Return a consistent UTC ISO-8601 timestamp with a Z suffix."""
    return parse_timestamp(value).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _optional_text(
    value: object, field_name: str, *, max_length: int = 4096
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise EventValidationError(f"{field_name} must be text when provided.")
    normalized = value.strip()
    if len(normalized) > max_length:
        raise EventValidationError(f"{field_name} exceeds {max_length} characters.")
    if _SECRET_VALUE_PATTERN.search(normalized):
        raise EventValidationError(f"{field_name} must not contain authentication secrets.")
    return normalized or None


def _freeze_metadata(value: object, path: str = "metadata", depth: int = 0) -> object:
    if depth > 8:
        raise EventValidationError(f"{path} exceeds the maximum metadata nesting depth.")
    if isinstance(value, Mapping):
        if len(value) > 500:
            raise EventValidationError(f"{path} contains too many metadata fields.")
        frozen: dict[str, object] = {}
        for key, item in value.items():
            if not isinstance(key, str) or not key.strip():
                raise EventValidationError(f"{path} keys must be non-empty text.")
            normalized_key = "".join(char for char in key.casefold() if char.isalnum())
            if any(part in normalized_key for part in _SECRET_KEY_PARTS):
                raise EventValidationError(
                    f"{path} must not contain authentication secrets."
                )
            frozen[key]: object = _freeze_metadata(item, f"{path}.{key}", depth + 1)
        return MappingProxyType(frozen)
    if isinstance(value, (list, tuple)):
        if len(value) > 1000:
            raise EventValidationError(f"{path} contains too many list items.")
        return tuple(_freeze_metadata(item, path, depth + 1) for item in value)
    if isinstance(value, str):
        if _SECRET_VALUE_PATTERN.search(value):
            raise EventValidationError(
                f"{path} must not contain authentication secrets."
            )
        return value
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    raise EventValidationError(f"{path} must contain JSON-compatible values.")


def _thaw_metadata(value: object) -> object:
    if isinstance(value, Mapping):
        return {key: _thaw_metadata(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw_metadata(item) for item in value]
    return value


@dataclass(frozen=True, slots=True)
class NormalizedEvent:
    """Validated event. Optional source facts remain None when unavailable."""

    event_type: EventType | str
    category: EventCategory | str
    source: EventSource | str
    source_type: SourceType | str
    timestamp: datetime | str
    description: str
    event_id: str = field(default_factory=lambda: str(uuid4()))
    schema_version: int = SCHEMA_VERSION
    hostname: str | None = None
    username: str | None = None
    source_ip: str | None = None
    process_name: str | None = None
    process_id: int | None = None
    sensor_id: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str | None = None
    parent_process_id: int | None = None
    severity: str | None = None
    correlation_id: str | None = None
    status: EventStatus | str | None = None
    metadata: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        event_type = _coerce_enum(EventType, self.event_type, "event_type")
        category = _coerce_enum(EventCategory, self.category, "category")
        source_type = _coerce_enum(SourceType, self.source_type, "source_type")
        if category != _EVENT_CATEGORIES[event_type]:
            raise EventValidationError(
                f"{event_type.value} must use category "
                f"{_EVENT_CATEGORIES[event_type].value}."
            )

        if isinstance(self.source, EventSource):
            source = self.source.value
        else:
            source = _optional_text(self.source, "source")
            if source is None:
                raise EventValidationError("source must be non-empty text.")
        normalized_source = source.casefold()
        if normalized_source.startswith("simulation") and source_type != SourceType.SIMULATED:
            raise EventValidationError("A simulation source must be labeled SIMULATED.")
        if normalized_source.startswith("dataset") and source_type != SourceType.DATASET:
            raise EventValidationError("A dataset source must be labeled DATASET.")
        if event_type == EventType.SIMULATION_MARKER and source_type != SourceType.SIMULATED:
            raise EventValidationError("SIMULATION_MARKER events must be SIMULATED.")

        event_id = _optional_text(self.event_id, "event_id", max_length=128)
        if event_id is None:
            raise EventValidationError("event_id must be non-empty text.")
        if (
            isinstance(self.schema_version, bool)
            or not isinstance(self.schema_version, int)
            or self.schema_version != SCHEMA_VERSION
        ):
            raise EventValidationError(
                f"schema_version must equal the current version ({SCHEMA_VERSION})."
            )
        timestamp = parse_timestamp(self.timestamp)

        description = _optional_text(self.description, "description", max_length=8192)
        if description is None:
            raise EventValidationError("description is required.")
        if _SECRET_VALUE_PATTERN.search(description):
            raise EventValidationError(
                "description must not contain authentication secrets."
            )

        source_ip = _optional_text(self.source_ip, "source_ip")
        if source_ip is not None:
            try:
                source_ip = str(ipaddress.ip_address(source_ip))
            except ValueError as exc:
                raise EventValidationError("source_ip must be a valid IP address.") from exc

        destination_ip = _optional_text(self.destination_ip, "destination_ip")
        if destination_ip is not None:
            try:
                destination_ip = str(ipaddress.ip_address(destination_ip))
            except ValueError as exc:
                raise EventValidationError("destination_ip must be a valid IP address.") from exc

        for name in ("process_id", "parent_process_id"):
            value = getattr(self, name)
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or value <= 0
            ):
                raise EventValidationError(f"{name} must be a positive integer.")
        for name in ("source_port", "destination_port"):
            value = getattr(self, name)
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535
            ):
                raise EventValidationError(f"{name} must be an integer from 1 to 65535.")
        protocol = _optional_text(self.protocol, "protocol")
        if protocol is not None:
            protocol = protocol.upper()
            if protocol not in {"TCP", "UDP", "ICMP", "OTHER"}:
                raise EventValidationError("protocol must be TCP, UDP, ICMP, or OTHER.")
        severity = _optional_text(self.severity, "severity")
        if severity is not None:
            severity = severity.upper()
            if severity not in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL", "WARNING"}:
                raise EventValidationError("severity must be an observed informational level.")

        status: str | None
        if self.status is None:
            status = None
        elif isinstance(self.status, EventStatus):
            status = self.status.value
        else:
            status = _optional_text(self.status, "status")

        if not isinstance(self.metadata, Mapping):
            raise EventValidationError("metadata must be a mapping.")
        metadata = _freeze_metadata(self.metadata)
        try:
            metadata_size = len(json.dumps(_thaw_metadata(metadata), allow_nan=False).encode("utf-8"))
        except (TypeError, ValueError, RecursionError) as exc:
            raise EventValidationError("metadata must be safely serializable JSON.") from exc
        if metadata_size > 64 * 1024:
            raise EventValidationError("metadata exceeds the 65536-byte limit.")

        object.__setattr__(self, "event_type", event_type)
        object.__setattr__(self, "category", category)
        object.__setattr__(self, "source", source)
        object.__setattr__(self, "source_type", source_type)
        object.__setattr__(self, "timestamp", timestamp)
        object.__setattr__(self, "event_id", event_id)
        object.__setattr__(self, "hostname", _optional_text(self.hostname, "hostname", max_length=255))
        object.__setattr__(self, "username", _optional_text(self.username, "username", max_length=256))
        object.__setattr__(self, "source_ip", source_ip)
        object.__setattr__(self, "destination_ip", destination_ip)
        object.__setattr__(self, "process_name", _optional_text(self.process_name, "process_name", max_length=512))
        object.__setattr__(self, "sensor_id", _optional_text(self.sensor_id, "sensor_id", max_length=128))
        object.__setattr__(self, "protocol", protocol)
        object.__setattr__(self, "severity", severity)
        object.__setattr__(self, "correlation_id", _optional_text(self.correlation_id, "correlation_id", max_length=128))
        object.__setattr__(self, "status", status)
        object.__setattr__(self, "metadata", metadata)

    @property
    def source_mode(self) -> str:
        """Compatibility view for the earlier Phase 0 source_mode terminology."""
        return self.source_type.value.casefold()

    @property
    def timestamp_utc(self) -> datetime:
        """Canonical v3 name; timestamp remains as a compatibility alias."""
        return self.timestamp

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation, including missing optionals as null."""
        return {
            "event_id": self.event_id,
            "schema_version": self.schema_version,
            "timestamp": format_timestamp(self.timestamp),
            "timestamp_utc": format_timestamp(self.timestamp),
            "event_type": self.event_type.value,
            "category": self.category.value,
            "source": self.source,
            "source_type": self.source_type.value,
            "hostname": self.hostname,
            "username": self.username,
            "source_ip": self.source_ip,
            "process_name": self.process_name,
            "process_id": self.process_id,
            "sensor_id": self.sensor_id,
            "destination_ip": self.destination_ip,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "protocol": self.protocol,
            "parent_process_id": self.parent_process_id,
            "severity": self.severity,
            "correlation_id": self.correlation_id,
            "status": self.status,
            "description": self.description,
            "metadata": _thaw_metadata(self.metadata),
        }

    def to_json(self) -> str:
        """Serialize with stable key ordering and reject non-finite values."""
        return json.dumps(self.to_dict(), sort_keys=True, allow_nan=False)

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> NormalizedEvent:
        """Read v2 records and canonical v3 data through one compatibility adapter."""
        if not isinstance(payload, Mapping):
            raise EventValidationError("event payload must be a mapping.")
        extra = set(payload) - _EVENT_FIELDS
        if extra:
            raise EventValidationError(
                "event payload contains unsupported fields: "
                + ", ".join(sorted(str(item) for item in extra))
            )
        required = {
            "schema_version",
            "event_type",
            "category",
            "source",
            "description",
        }
        missing = required - set(payload)
        if missing:
            raise EventValidationError(
                "event payload is missing required fields: "
                + ", ".join(sorted(missing))
            )
        timestamp = payload.get("timestamp_utc", payload.get("timestamp"))
        if timestamp is None:
            raise EventValidationError("event payload is missing required fields: timestamp_utc")
        if "timestamp" in payload and "timestamp_utc" in payload:
            if parse_timestamp(payload["timestamp"]) != parse_timestamp(payload["timestamp_utc"]):  # type: ignore[arg-type]
                raise EventValidationError("timestamp and timestamp_utc must refer to the same instant.")
        version = payload["schema_version"]
        if isinstance(version, bool) or not isinstance(version, int) or version not in {2, SCHEMA_VERSION}:
            raise EventValidationError("schema_version must be 2 or the current version (3).")
        source_type = payload.get("source_type")
        legacy_mode = payload.get("source_mode")
        if legacy_mode is not None:
            if not isinstance(legacy_mode, str):
                raise EventValidationError("source_mode must be REAL or SIMULATED when provided.")
            if legacy_mode.upper() not in {"REAL", "SIMULATED"}:
                raise EventValidationError("source_mode must be REAL or SIMULATED when provided.")
            if source_type is not None and str(source_type).upper() != legacy_mode.upper():
                raise EventValidationError("source_type and source_mode must agree when both are provided.")
        if source_type is None:
            if not isinstance(legacy_mode, str):
                raise EventValidationError("event payload is missing required fields: source_type")
            source_type = legacy_mode.upper()
        return cls(
            event_id=payload.get("event_id", str(uuid4())),  # type: ignore[arg-type]
            schema_version=SCHEMA_VERSION,
            timestamp=timestamp,  # type: ignore[arg-type]
            event_type=payload["event_type"],  # type: ignore[arg-type]
            category=payload["category"],  # type: ignore[arg-type]
            source=payload["source"],  # type: ignore[arg-type]
            source_type=source_type,  # type: ignore[arg-type]
            hostname=payload.get("hostname"),  # type: ignore[arg-type]
            username=payload.get("username"),  # type: ignore[arg-type]
            source_ip=payload.get("source_ip"),  # type: ignore[arg-type]
            process_name=payload.get("process_name"),  # type: ignore[arg-type]
            process_id=payload.get("process_id"),  # type: ignore[arg-type]
            sensor_id=payload.get("sensor_id"),  # type: ignore[arg-type]
            destination_ip=payload.get("destination_ip"),  # type: ignore[arg-type]
            source_port=payload.get("source_port"),  # type: ignore[arg-type]
            destination_port=payload.get("destination_port"),  # type: ignore[arg-type]
            protocol=payload.get("protocol"),  # type: ignore[arg-type]
            parent_process_id=payload.get("parent_process_id"),  # type: ignore[arg-type]
            severity=payload.get("severity"),  # type: ignore[arg-type]
            correlation_id=payload.get("correlation_id"),  # type: ignore[arg-type]
            status=payload.get("status"),  # type: ignore[arg-type]
            description=payload["description"],  # type: ignore[arg-type]
            metadata=payload.get("metadata", {}),  # type: ignore[arg-type]
        )

    @classmethod
    def from_json(cls, payload: str) -> NormalizedEvent:
        """Parse and validate a JSON event."""
        try:
            decoded = json.loads(payload)
        except (TypeError, json.JSONDecodeError) as exc:
            raise EventValidationError("event payload must be valid JSON.") from exc
        if not isinstance(decoded, Mapping):
            raise EventValidationError("event JSON must contain an object.")
        return cls.from_dict(decoded)





