"""Collector orchestration and a future-GUI-friendly monitoring service."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable, Sequence
import logging
import threading

from collectors.base_collector import BaseCollector, CollectorHealth, CollectorStatus
from collectors.system_collector import SystemProcessCollector, SystemResourceCollector
from collectors.windows_event_collector import WindowsEventCollector
from config.settings import load_settings
from core.event_schema import NormalizedEvent
from database.db_manager import DatabaseManager
from services.event_processing_service import EventProcessingService

logger = logging.getLogger("os_sentinel.monitoring")
_DEFAULT_QUEUE_LIMIT = 10000


class CollectorManager:
    """Own collector lifecycle, status, and bounded event delivery."""

    def __init__(
        self,
        collectors: Sequence[BaseCollector],
        *,
        event_handler: Callable[[NormalizedEvent], None] | None = None,
        queue_limit: int = _DEFAULT_QUEUE_LIMIT,
    ) -> None:
        if isinstance(queue_limit, bool) or not isinstance(queue_limit, int) or queue_limit < 1:
            raise ValueError("queue_limit must be a positive integer.")
        names = [collector.name for collector in collectors]
        if len(names) != len(set(names)):
            raise ValueError("collector names must be unique.")
        self.collectors = tuple(collectors)
        self._event_handler = event_handler
        self._queue: deque[NormalizedEvent] = deque(maxlen=queue_limit)
        self._queue_limit = queue_limit
        self._dropped_event_count = 0
        self._lock = threading.RLock()
        self._lifecycle_lock = threading.Lock()
        self._started = False
        self._start_errors: dict[str, str] = {}

    @property
    def dropped_event_count(self) -> int:
        with self._lock:
            return self._dropped_event_count

    def set_event_handler(
        self, handler: Callable[[NormalizedEvent], None] | None
    ) -> None:
        if handler is not None and not callable(handler):
            raise TypeError("event handler must be callable or None.")
        with self._lock:
            self._event_handler = handler

    def start(self) -> None:
        """Start all collectors independently; one failure does not block peers."""
        with self._lifecycle_lock:
            with self._lock:
                if self._started:
                    return
                self._started = True
            for collector in self.collectors:
                try:
                    collector.set_event_handler(self._receive_event)
                    started = collector.start()
                    if started is not False:
                        with self._lock:
                            self._start_errors.pop(collector.name, None)
                except Exception as exc:
                    with self._lock:
                        self._start_errors[collector.name] = type(exc).__name__
                    logger.warning(
                        "Collector %s could not start (%s).",
                        collector.name,
                        type(exc).__name__,
                    )

    def stop(self, *, timeout_seconds: float = 5.0) -> bool:
        """Stop every collector and report whether all worker threads exited."""
        all_stopped = True
        with self._lifecycle_lock:
            for collector in self.collectors:
                try:
                    stopped = collector.stop(timeout_seconds=timeout_seconds)
                    alive = bool(getattr(collector, "worker_thread_alive", stopped is False))
                    if alive:
                        all_stopped = False
                except Exception as exc:
                    alive = bool(getattr(collector, "worker_thread_alive", True))
                    if alive:
                        all_stopped = False
                    with self._lock:
                        self._start_errors[collector.name] = type(exc).__name__
                    logger.warning(
                        "Collector %s did not stop cleanly (%s).",
                        collector.name,
                        type(exc).__name__,
                    )
            with self._lock:
                self._started = not all_stopped
        return all_stopped

    def get_status(self) -> tuple[dict[str, object], ...]:
        """Return serializable status records for a GUI or diagnostics page."""
        statuses: list[dict[str, object]] = []
        with self._lock:
            start_errors = dict(self._start_errors)
        for collector in self.collectors:
            try:
                status = collector.get_status()
                record = status.to_dict() if isinstance(status, CollectorHealth) else dict(status)
            except Exception as exc:
                record = {
                    "name": getattr(collector, "name", type(collector).__name__),
                    "status": CollectorStatus.ERROR.value,
                    "message": "Collector status is unavailable.",
                    "running": False,
                    "last_collected_at": None,
                    "events_collected": 0,
                    "last_error_type": type(exc).__name__,
                }
            if collector.name in start_errors and record.get("status") == CollectorStatus.STOPPED.value:
                record["status"] = CollectorStatus.ERROR.value
                record["message"] = "Collector lifecycle operation failed."
                record["last_error_type"] = start_errors[collector.name]
            statuses.append(record)
        return tuple(statuses)

    def drain_events(self, limit: int | None = None) -> tuple[NormalizedEvent, ...]:
        """Drain normalized events queued for a future processing/UI pipeline."""
        if limit is not None and (
            isinstance(limit, bool) or not isinstance(limit, int) or limit < 0
        ):
            raise ValueError("limit must be a non-negative integer or None.")
        with self._lock:
            count = len(self._queue) if limit is None else min(limit, len(self._queue))
            return tuple(self._queue.popleft() for _ in range(count))

    def _receive_event(self, event: NormalizedEvent) -> None:
        with self._lock:
            if len(self._queue) == self._queue_limit:
                self._dropped_event_count += 1
            self._queue.append(event)
            handler = self._event_handler
        if handler is not None:
            try:
                handler(event)
            except Exception as exc:
                logger.warning(
                    "Event pipeline handler failed with %s.", type(exc).__name__
                )


class MonitoringService:
    """Application service that coordinates optional real collectors.

    Applications can inject event_handler to connect normalized events to a
    processing pipeline. Without one, events remain available through
    drain_events(); real collection failures never turn into simulated events.
    """

    def __init__(
        self,
        database: DatabaseManager | None = None,
        *,
        collectors: Sequence[BaseCollector] | None = None,
        event_handler: Callable[[NormalizedEvent], None] | None = None,
        queue_limit: int = _DEFAULT_QUEUE_LIMIT,
    ) -> None:
        self.database = database
        self.pipeline: EventProcessingService | None = None
        selected_handler = event_handler
        if database is not None:
            self.pipeline = EventProcessingService(database)

            def process_and_forward(event: NormalizedEvent) -> None:
                self.pipeline.process_event(event)
                if event_handler is not None:
                    event_handler(event)

            selected_handler = process_and_forward
        settings = load_settings()
        interval = max(1.0, float(settings.refresh_interval_seconds))
        selected_collectors: Sequence[BaseCollector]
        if collectors is None:
            selected_collectors = (
                WindowsEventCollector(interval_seconds=interval),
                SystemProcessCollector(interval_seconds=interval),
                SystemResourceCollector(interval_seconds=interval),
            )
        else:
            selected_collectors = collectors
        self.manager = CollectorManager(
            selected_collectors,
            event_handler=selected_handler,
            queue_limit=queue_limit,
        )

    def start(self) -> None:
        """Start collectors; unavailable optional adapters report status."""
        self.manager.start()

    def stop(self, *, timeout_seconds: float = 5.0) -> bool:
        return self.manager.stop(timeout_seconds=timeout_seconds)

    def get_collector_statuses(self) -> tuple[dict[str, object], ...]:
        return self.manager.get_status()

    def drain_events(self, limit: int | None = None) -> tuple[NormalizedEvent, ...]:
        return self.manager.drain_events(limit)

    def set_event_handler(
        self, handler: Callable[[NormalizedEvent], None] | None
    ) -> None:
        self.manager.set_event_handler(handler)
