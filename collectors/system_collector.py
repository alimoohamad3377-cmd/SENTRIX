"""Read-only psutil process and resource collectors."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
import importlib
import logging
import math
import platform
import time
from typing import Any

from collectors.base_collector import BaseCollector, CollectorStatus
from core.event_schema import (
    EventCategory,
    EventSource,
    EventStatus,
    EventType,
    NormalizedEvent,
    SourceType,
)

logger = logging.getLogger("os_sentinel.collectors.psutil")
_MAX_PROCESS_COUNT = 5000
_MAX_SAMPLE_INTERVAL_SECONDS = 3600.0


def _finite_number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def _safe_hostname() -> str | None:
    try:
        value = platform.node().strip()
        return value or None
    except Exception:
        return None


def _psutil_exception_names(module: object) -> tuple[type[BaseException], ...]:
    names = ("AccessDenied", "NoSuchProcess", "ZombieProcess")
    types = tuple(
        candidate
        for candidate in (getattr(module, name, None) for name in names)
        if isinstance(candidate, type) and issubclass(candidate, BaseException)
    )
    return types


class _PsutilCollector(BaseCollector):
    def __init__(
        self,
        name: str,
        *,
        interval_seconds: float = 5.0,
        system: object | None = None,
    ) -> None:
        super().__init__(name, interval_seconds=interval_seconds)
        self._system = system

    def _preflight(self) -> tuple[CollectorStatus, str] | None:
        if self._system is None:
            try:
                self._system = importlib.import_module("psutil")
            except (ImportError, OSError):
                return (
                    CollectorStatus.UNSUPPORTED,
                    "psutil is unavailable. Install a compatible psutil build to enable system collection.",
                )
        if not hasattr(self._system, "process_iter") and self.name == "system_processes":
            return (
                CollectorStatus.UNSUPPORTED,
                "The installed psutil build does not support process iteration.",
            )
        if self.name == "system_resources" and not all(
            hasattr(self._system, field) for field in ("cpu_percent", "virtual_memory")
        ):
            return (
                CollectorStatus.UNSUPPORTED,
                "The installed psutil build does not expose CPU and memory sampling.",
            )
        return None

    def _process_exception_types(self) -> tuple[type[BaseException], ...]:
        return _psutil_exception_names(self._system)


class SystemProcessCollector(_PsutilCollector):
    """Emit normalized first-seen/disappeared process observations.

    Command lines are never collected. Executable paths are excluded by default
    and can be opted into for a local installation where their disclosure is
    appropriate.
    """

    def __init__(
        self,
        *,
        interval_seconds: float = 5.0,
        system: object | None = None,
        include_executable_path: bool = False,
        max_processes: int = 2000,
    ) -> None:
        if not isinstance(include_executable_path, bool):
            raise ValueError("include_executable_path must be a boolean.")
        if (
            isinstance(max_processes, bool)
            or not isinstance(max_processes, int)
            or not 1 <= max_processes <= _MAX_PROCESS_COUNT
        ):
            raise ValueError(f"max_processes must be between 1 and {_MAX_PROCESS_COUNT}.")
        super().__init__(
            "system_processes", interval_seconds=interval_seconds, system=system
        )
        self.include_executable_path = include_executable_path
        self.max_processes = max_processes
        self._seen: dict[tuple[int, float | None], dict[str, object]] = {}

    def _collect(self) -> Iterable[NormalizedEvent]:
        system = self._system
        if system is None:
            return ()
        attrs = ["pid", "name", "username", "create_time", "cpu_percent", "memory_percent"]
        if self.include_executable_path:
            attrs.append("exe")
        current: dict[tuple[int, float | None], dict[str, object]] = {}
        truncated = False
        iterator = system.process_iter(attrs=attrs)
        for index, process in enumerate(iterator):
            if index >= self.max_processes:
                truncated = True
                break
            try:
                raw_info = getattr(process, "info", None)
                info = raw_info if isinstance(raw_info, Mapping) else {}
                pid = info.get("pid", getattr(process, "pid", None))
                if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
                    continue
                process_name = _non_empty_text(info.get("name"))
                if process_name is None:
                    # Process name is useful but optional; do not fabricate it.
                    process_name = None
                username = _non_empty_text(info.get("username"))
                creation_epoch = _finite_number(info.get("create_time"))
                identity = (pid, creation_epoch)
                record: dict[str, object] = {
                    "pid": pid,
                    "process_name": process_name,
                    "username": username,
                    "creation_epoch": creation_epoch,
                    "cpu_percent": _finite_number(info.get("cpu_percent")),
                    "memory_percent": _finite_number(info.get("memory_percent")),
                }
                if self.include_executable_path:
                    record["executable_path"] = _non_empty_text(info.get("exe"))
                current[identity] = record
            except Exception as exc:
                if isinstance(exc, self._process_exception_types()) or type(exc).__name__ in {
                    "AccessDenied",
                    "NoSuchProcess",
                    "ZombieProcess",
                }:
                    continue
                logger.debug("Skipping a process record after %s.", type(exc).__name__)

        now = datetime.now(timezone.utc)
        events: list[NormalizedEvent] = []
        for identity, record in current.items():
            if identity not in self._seen:
                events.append(self._to_event(record, EventType.PROCESS_START, now))
        if not truncated:
            for identity, record in self._seen.items():
                if identity not in current:
                    events.append(self._to_event(record, EventType.PROCESS_STOP, now))
        self._seen = current if not truncated else {**self._seen, **current}
        return tuple(events)

    def _to_event(
        self,
        process: Mapping[str, object],
        event_type: EventType,
        observed_at: datetime,
    ) -> NormalizedEvent:
        creation_epoch = process.get("creation_epoch")
        timestamp = observed_at
        creation_time_utc: str | None = None
        if isinstance(creation_epoch, (int, float)) and not isinstance(creation_epoch, bool):
            try:
                creation_time = datetime.fromtimestamp(
                    float(creation_epoch), tz=timezone.utc
                )
                creation_time_utc = creation_time.isoformat()
                if event_type == EventType.PROCESS_START:
                    timestamp = creation_time
            except (OverflowError, OSError, ValueError):
                creation_time_utc = None
        metadata: dict[str, object] = {
            "observation_kind": (
                "first_seen_snapshot"
                if event_type == EventType.PROCESS_START
                else "disappeared_from_snapshot"
            ),
        }
        for key in ("cpu_percent", "memory_percent", "executable_path"):
            value = process.get(key)
            if value is not None:
                metadata[key] = value
        if creation_time_utc is not None:
            metadata["creation_time_utc"] = creation_time_utc

        is_start = event_type == EventType.PROCESS_START
        return NormalizedEvent(
            event_type=event_type,
            category=EventCategory.PROCESS,
            source=EventSource.PSUTIL,
            source_type=SourceType.REAL,
            timestamp=timestamp,
            hostname=_safe_hostname(),
            username=process.get("username"),  # type: ignore[arg-type]
            process_name=process.get("process_name"),  # type: ignore[arg-type]
            process_id=process.get("pid"),  # type: ignore[arg-type]
            status=EventStatus.STARTED if is_start else EventStatus.STOPPED,
            description=(
                "Process was first observed in a collector snapshot; its creation time may precede collection."
                if is_start
                else "Previously observed process was absent from a complete collector snapshot."
            ),
            metadata=metadata,
        )


class SystemResourceCollector(_PsutilCollector):
    """Emit one bounded CPU/memory observation at the configured interval."""

    def __init__(
        self,
        *,
        interval_seconds: float = 5.0,
        system: object | None = None,
        cpu_anomaly_threshold: float = 90.0,
        memory_anomaly_threshold: float = 90.0,
    ) -> None:
        if (
            isinstance(interval_seconds, bool)
            or not isinstance(interval_seconds, (int, float))
            or not math.isfinite(interval_seconds)
            or interval_seconds < 1
        ):
            raise ValueError("resource sampling interval must be between one second and one hour.")
        for field_name, value in (
            ("cpu_anomaly_threshold", cpu_anomaly_threshold),
            ("memory_anomaly_threshold", memory_anomaly_threshold),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or not 1 <= value <= 100
            ):
                raise ValueError(f"{field_name} must be between 1 and 100.")
        super().__init__(
            "system_resources", interval_seconds=interval_seconds, system=system
        )
        self.cpu_anomaly_threshold = float(cpu_anomaly_threshold)
        self.memory_anomaly_threshold = float(memory_anomaly_threshold)
        self._last_sample_monotonic: float | None = None

    def _collect(self) -> Iterable[NormalizedEvent]:
        now_monotonic = time.monotonic()
        if (
            self._last_sample_monotonic is not None
            and now_monotonic - self._last_sample_monotonic < self.interval_seconds
        ):
            return ()
        self._last_sample_monotonic = now_monotonic
        system = self._system
        if system is None:
            return ()
        try:
            cpu_percent = _finite_number(system.cpu_percent(interval=None))
        except (AttributeError, NotImplementedError):
            cpu_percent = None
        try:
            memory = system.virtual_memory()
        except (AttributeError, NotImplementedError):
            memory = None
        memory_percent = _finite_number(getattr(memory, "percent", None))
        available_memory = getattr(memory, "available", None)
        if isinstance(available_memory, bool) or not isinstance(available_memory, int) or available_memory < 0:
            available_memory = None
        anomalous = (
            cpu_percent is not None and cpu_percent >= self.cpu_anomaly_threshold
        ) or (
            memory_percent is not None
            and memory_percent >= self.memory_anomaly_threshold
        )
        metadata: dict[str, object] = {}
        if cpu_percent is not None:
            metadata["cpu_percent"] = cpu_percent
        if memory_percent is not None:
            metadata["memory_percent"] = memory_percent
        if available_memory is not None:
            metadata["available_memory_bytes"] = available_memory
        return (
            NormalizedEvent(
                event_type=EventType.RESOURCE_UPDATE,
                category=EventCategory.RESOURCE,
                source=EventSource.PSUTIL,
                source_type=SourceType.REAL,
                timestamp=datetime.now(timezone.utc),
                hostname=_safe_hostname(),
                status=EventStatus.ANOMALY if anomalous else EventStatus.INFO,
                description=(
                    "High CPU or memory reading observed; this is a resource anomaly for review, not a confirmed attack."
                    if anomalous
                    else "CPU and memory resource observation."
                ),
                metadata=metadata,
            ),
        )


class SystemCollector(SystemResourceCollector):
    """Backward-compatible name for the resource collector."""
    pass


def _non_empty_text(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    return normalized or None
