"""Read-only collector contract and shared polling lifecycle."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
import logging
import math
import threading
from core.event_schema import NormalizedEvent

logger = logging.getLogger("os_sentinel.collectors")
_MAX_INTERVAL_SECONDS = 3600.0
_MIN_INTERVAL_SECONDS = 0.1


class CollectorStatus(StrEnum):
    """Health values suitable for display in the future GUI."""

    AVAILABLE = "AVAILABLE"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    UNSUPPORTED = "UNSUPPORTED"
    ERROR = "ERROR"
    STOPPED = "STOPPED"


@dataclass(frozen=True, slots=True)
class CollectorHealth:
    """Small, privacy-safe collector status snapshot."""

    name: str
    status: CollectorStatus
    message: str
    running: bool
    last_collected_at: str | None
    events_collected: int
    last_error_type: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "status": self.status.value,
            "message": self.message,
            "running": self.running,
            "last_collected_at": self.last_collected_at,
            "events_collected": self.events_collected,
            "last_error_type": self.last_error_type,
        }


class BaseCollector:
    """Base class for bounded, stoppable polling collectors.

    Subclasses implement only _collect(). The shared worker isolates failures,
    emits normalized events through a callback, and never logs event payloads.
    """

    def __init__(
        self,
        name: str,
        *,
        interval_seconds: float = 5.0,
        on_event: Callable[[NormalizedEvent], None] | None = None,
    ) -> None:
        if (
            isinstance(interval_seconds, bool)
            or not isinstance(interval_seconds, (int, float))
            or not math.isfinite(interval_seconds)
            or not _MIN_INTERVAL_SECONDS <= interval_seconds <= _MAX_INTERVAL_SECONDS
        ):
            raise ValueError(
                f"interval_seconds must be between {_MIN_INTERVAL_SECONDS} "
                f"and {_MAX_INTERVAL_SECONDS}."
            )
        self.name = name
        self.interval_seconds = float(interval_seconds)
        self._on_event = on_event
        self._lock = threading.RLock()
        self._lifecycle_lock = threading.Lock()
        self._collect_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._status = CollectorStatus.STOPPED
        self._message = "Collector has not been started."
        self._last_collected_at: str | None = None
        self._events_collected = 0
        self._last_error_type: str | None = None

    def set_event_handler(
        self, handler: Callable[[NormalizedEvent], None] | None
    ) -> None:
        """Set the callback used by a manager or application service."""
        if handler is not None and not callable(handler):
            raise TypeError("event handler must be callable or None.")
        with self._lock:
            self._on_event = handler

    def _preflight(self) -> tuple[CollectorStatus, str] | None:
        """Return an unavailable state, or None when collection can be tried."""
        return None

    def start(self) -> bool:
        """Start at most one worker. An unavailable collector stays disabled."""
        with self._lifecycle_lock:
            return self._start_locked()

    def _start_locked(self) -> bool:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
        unavailable = self._preflight()
        if unavailable is not None:
            self._set_status(*unavailable)
            return False
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            self._stop_event = threading.Event()
            self._set_status(CollectorStatus.AVAILABLE, "Collector is running.")
            worker = threading.Thread(
                target=self._run,
                name=f"OSSentinel-{self.name}",
                daemon=True,
            )
            self._thread = worker
            try:
                worker.start()
            except RuntimeError as exc:
                self._thread = None
                self._set_status(
                    CollectorStatus.ERROR,
                    "Collector worker could not be started.",
                    error_type=type(exc).__name__,
                )
                return False
            return True

    def stop(self, *, timeout_seconds: float = 5.0) -> bool:
        """Signal and join the worker without waiting indefinitely."""
        with self._lifecycle_lock:
            return self._stop_locked(timeout_seconds=timeout_seconds)

    def _stop_locked(self, *, timeout_seconds: float = 5.0) -> bool:
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds < 0
        ):
            raise ValueError("timeout_seconds must be a finite non-negative number.")
        with self._lock:
            worker = self._thread
            self._stop_event.set()
        is_current_worker = worker is threading.current_thread()
        if worker is not None and worker.is_alive() and not is_current_worker:
            worker.join(float(timeout_seconds))
        if is_current_worker:
            return True
        if worker is not None and worker.is_alive():
            self._set_status(
                CollectorStatus.ERROR,
                "Collector worker did not stop before the timeout.",
                error_type="ShutdownTimeout",
            )
            return False
        with self._lock:
            self._thread = None
            if self._status == CollectorStatus.AVAILABLE:
                self._status = CollectorStatus.STOPPED
                self._message = "Collector is stopped."
            return True

    def collect(self) -> tuple[NormalizedEvent, ...]:
        """Collect one serialized batch, returning empty on adapter failure."""
        with self._collect_lock:
            return self._collect_locked()

    def _collect_locked(self) -> tuple[NormalizedEvent, ...]:
        unavailable = self._preflight()
        if unavailable is not None:
            self._set_status(*unavailable)
            return ()
        try:
            events = tuple(self._collect())
            if any(not isinstance(event, NormalizedEvent) for event in events):
                raise TypeError("collector returned a non-normalized event.")
        except Exception as exc:  # Adapters translate known permission states below.
            status, message = self._classify_exception(exc)
            self._set_status(status, message, error_type=type(exc).__name__)
            logger.warning(
                "Collector %s failed with %s.", self.name, type(exc).__name__
            )
            return ()
        with self._lock:
            self._status = CollectorStatus.AVAILABLE
            self._message = "Collection completed."
            self._last_collected_at = datetime.now(timezone.utc).isoformat()
            self._events_collected += len(events)
            self._last_error_type = None
        return events

    @property
    def worker_thread_alive(self) -> bool:
        """Whether the collector worker thread still exists, including during stop."""
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def get_status(self) -> CollectorHealth:
        """Return a GUI-ready, privacy-safe health snapshot."""
        with self._lock:
            thread = self._thread
            return CollectorHealth(
                name=self.name,
                status=self._status,
                message=self._message,
                running=thread is not None and thread.is_alive() and not self._stop_event.is_set(),
                last_collected_at=self._last_collected_at,
                events_collected=self._events_collected,
                last_error_type=self._last_error_type,
            )

    def _collect(self) -> Iterable[NormalizedEvent]:
        raise NotImplementedError

    def _classify_exception(
        self, exc: Exception
    ) -> tuple[CollectorStatus, str]:
        return CollectorStatus.ERROR, "Collection failed; see operational logs."

    def _set_status(
        self,
        status: CollectorStatus,
        message: str,
        *,
        error_type: str | None = None,
    ) -> None:
        with self._lock:
            self._status = status
            self._message = message
            self._last_error_type = error_type

    def _run(self) -> None:
        while not self._stop_event.is_set():
            events = self.collect()
            with self._lock:
                handler = self._on_event
            if handler is not None:
                for event in events:
                    if self._stop_event.is_set():
                        break
                    try:
                        handler(event)
                    except Exception as exc:
                        logger.warning(
                            "Event handler for collector %s failed with %s.",
                            self.name,
                            type(exc).__name__,
                        )
            if self._stop_event.wait(self.interval_seconds):
                break
