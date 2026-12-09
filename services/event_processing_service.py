"""Durable event-to-detection-to-alert application pipeline."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass
import threading

from alerts.alert_manager import Alert, AlertManager
from core.event_schema import NormalizedEvent
from database.db_manager import DatabaseManager
from database.repositories import EventRepository
from detection.detection_engine import DetectionEngine
from detection.models import DetectionResult

_EVENT_BATCH_SIZE = 512


@dataclass(frozen=True, slots=True)
class ProcessingSummary:
    events_received: int
    events_persisted: int
    detections: tuple[DetectionResult, ...]
    alerts: tuple[Alert, ...]


class EventProcessingService:
    """Persist normalized events, evaluate rules, then persist alert outcomes.

    Calls are serialized so concurrent collector callbacks cannot reorder access
    to the engine and repositories. Detection results awaiting an alert write
    remain in a bounded in-memory retry set; a later call retries them before
    accepting more work.
    """

    def __init__(
        self,
        database: DatabaseManager,
        *,
        engine: DetectionEngine | None = None,
        alert_manager: AlertManager | None = None,
    ) -> None:
        self.database = database
        self.database.initialize()
        self.events = EventRepository(database)
        self.engine = engine or DetectionEngine.from_config_file()
        self.alerts = alert_manager or AlertManager(database)
        self._pending_results: OrderedDict[str, DetectionResult] = OrderedDict()
        self._lock = threading.RLock()

    def process_event(self, event: NormalizedEvent) -> ProcessingSummary:
        """Persist and evaluate one validated normalized event."""
        return self.process_events((event,))

    def process_events(self, events: Iterable[NormalizedEvent]) -> ProcessingSummary:
        """Process a large iterable in bounded chunks without losing provenance."""
        received = 0
        persisted = 0
        all_detections: list[DetectionResult] = []
        all_alerts: list[Alert] = []
        batch: list[NormalizedEvent] = []
        with self._lock:
            self._flush_pending(all_alerts)
            for event in events:
                if not isinstance(event, NormalizedEvent):
                    raise TypeError("EventProcessingService accepts NormalizedEvent values only.")
                batch.append(event)
                if len(batch) >= _EVENT_BATCH_SIZE:
                    counts = self._process_batch(batch, all_detections, all_alerts)
                    received += counts[0]
                    persisted += counts[1]
                    batch.clear()
            if batch:
                counts = self._process_batch(batch, all_detections, all_alerts)
                received += counts[0]
                persisted += counts[1]
        return ProcessingSummary(
            events_received=received,
            events_persisted=persisted,
            detections=tuple(all_detections),
            alerts=tuple(all_alerts),
        )

    def retry_pending_alerts(self) -> tuple[Alert, ...]:
        """Retry in-memory detection results whose alert write previously failed."""
        with self._lock:
            output: list[Alert] = []
            self._flush_pending(output)
            return tuple(output)

    def pending_alert_count(self) -> int:
        with self._lock:
            return len(self._pending_results)

    def _process_batch(
        self,
        batch: list[NormalizedEvent],
        detections: list[DetectionResult],
        alerts: list[Alert],
    ) -> tuple[int, int]:
        saved, canonical_events = self.events.save_many_for_processing(batch)
        results = self.engine.evaluate(canonical_events)
        detections.extend(results)
        for result in results:
            self._pending_results[result.detection_id] = result
            self._pending_results.move_to_end(result.detection_id)
        self._flush_pending(alerts)
        return len(batch), saved

    def _flush_pending(self, output: list[Alert]) -> None:
        while self._pending_results:
            detection_id, result = next(iter(self._pending_results.items()))
            alert = self.alerts.create_from_result(result)
            output.append(alert)
            del self._pending_results[detection_id]
