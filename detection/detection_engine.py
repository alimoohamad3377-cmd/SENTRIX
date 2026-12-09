"""Incremental, thread-safe rule-based detection engine."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from datetime import datetime, timezone
import threading
from uuid import NAMESPACE_URL, uuid4, uuid5

from core.event_schema import NormalizedEvent, parse_timestamp
from detection.models import DetectionResult
from detection.risk_assessment import Severity
from detection.rules import (
    RuleMatch,
    RuleRegistry,
    build_default_registry,
    load_rule_configuration,
)

_DEFAULT_EVENT_ID_CACHE = 100000
_DEFAULT_INCIDENT_CACHE = 10000
_BATCH_SIZE = 4096


class DetectionEngine:
    """Process only new events; rules retain bounded per-key correlation windows."""

    def __init__(
        self,
        registry: RuleRegistry | None = None,
        *,
        clock: Callable[[], datetime] | None = None,
        id_factory: Callable[[], str] | None = None,
        max_seen_event_ids: int = _DEFAULT_EVENT_ID_CACHE,
        max_incident_results: int = _DEFAULT_INCIDENT_CACHE,
    ) -> None:
        _positive_int(max_seen_event_ids, "max_seen_event_ids")
        _positive_int(max_incident_results, "max_incident_results")
        self.registry = registry or build_default_registry()
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._id_factory = id_factory or (lambda: str(uuid4()))
        self._max_seen_event_ids = max_seen_event_ids
        self._max_incident_results = max_incident_results
        self._seen_event_ids: OrderedDict[str, None] = OrderedDict()
        self._incident_results: OrderedDict[str, DetectionResult] = OrderedDict()
        self._lock = threading.RLock()
        self.events_processed = 0

    @classmethod
    def from_config_file(
        cls,
        path: str | None = None,
        **kwargs: object,
    ) -> DetectionEngine:
        """Construct the default registry from an editable JSON config file."""
        config = load_rule_configuration(path)
        return cls(build_default_registry(config), **kwargs)

    @classmethod
    def from_configuration(
        cls,
        configuration: Mapping[str, object],
        **kwargs: object,
    ) -> DetectionEngine:
        """Construct from a validated JSON-like mapping."""
        return cls(build_default_registry(configuration), **kwargs)

    def evaluate(self, events: Iterable[NormalizedEvent]) -> list[DetectionResult]:
        """Evaluate a large iterable in bounded batches and return new/updated results.

        Input must be normalized events. Event IDs are deduplicated in a bounded
        LRU; rules only inspect their bounded per-group time windows.
        """
        output: OrderedDict[str, DetectionResult] = OrderedDict()
        batch: list[NormalizedEvent] = []
        with self._lock:
            for event in events:
                if not isinstance(event, NormalizedEvent):
                    raise TypeError("DetectionEngine accepts only NormalizedEvent values.")
                batch.append(event)
                if len(batch) >= _BATCH_SIZE:
                    self._process_batch(batch, output)
                    batch.clear()
            if batch:
                self._process_batch(batch, output)
        return list(output.values())

    def process_event(self, event: NormalizedEvent) -> list[DetectionResult]:
        """Convenience method for an event-processing callback."""
        return self.evaluate((event,))

    def reset(self) -> None:
        """Clear event deduplication, incident results, and rule correlation state."""
        with self._lock:
            self._seen_event_ids.clear()
            self._incident_results.clear()
            self.events_processed = 0
            for rule in self.registry.rules:
                rule.reset()

    def replace_registry(self, registry: RuleRegistry, *, reset_rules: bool = True) -> None:
        """Atomically replace validated rule configuration for future events."""
        if not isinstance(registry, RuleRegistry):
            raise TypeError("registry must be a RuleRegistry.")
        with self._lock:
            if reset_rules:
                for rule in registry.rules:
                    rule.reset()
            self.registry = registry

    def _process_batch(
        self,
        batch: list[NormalizedEvent],
        output: OrderedDict[str, DetectionResult],
    ) -> None:
        fresh: list[NormalizedEvent] = []
        for event in batch:
            if event.event_id in self._seen_event_ids:
                self._seen_event_ids.move_to_end(event.event_id)
                continue
            self._seen_event_ids[event.event_id] = None
            if len(self._seen_event_ids) > self._max_seen_event_ids:
                self._seen_event_ids.popitem(last=False)
            fresh.append(event)
        fresh.sort(key=lambda item: (item.timestamp, item.event_id))
        for event in fresh:
            self.events_processed += 1
            for rule in self.registry.enabled_rules:
                for match in rule.process(event):
                    result = self._materialize(match)
                    if result is not None:
                        output[result.detection_id] = result

    def _materialize(self, match: RuleMatch) -> DetectionResult | None:
        incident_id = str(
            uuid5(
                NAMESPACE_URL,
                f"os-sentinel:{match.rule_id}:{match.incident_key}:"
                f"{match.incident_seed_event_id}",
            )
        )
        existing = self._incident_results.get(incident_id)
        if existing is not None:
            self._incident_results.move_to_end(incident_id)
            if _severity_rank(match.severity) <= _severity_rank(existing.severity):
                return None
            updated_at = parse_timestamp(self._clock())
            result = replace(
                existing,
                related_event_ids=tuple(
                    dict.fromkeys((*existing.related_event_ids, *match.related_event_ids))
                ),
                severity=match.severity,
                evidence_strength=match.evidence_strength,
                source_names=tuple(sorted(set((*existing.source_names, *match.source_names)))),
                explanation=match.explanation,
                recommended_action=match.recommended_action,
                evidence=match.evidence,
                updated_at=updated_at,
            )
            self._incident_results[incident_id] = result
            return result

        detection_id = self._id_factory()
        if not isinstance(detection_id, str) or not detection_id.strip():
            raise ValueError("id_factory must return non-empty text.")
        result = DetectionResult(
            detection_id=detection_id,
            incident_id=incident_id,
            rule_id=match.rule_id,
            rule_name=match.rule_name,
            related_event_ids=match.related_event_ids,
            detected_at=parse_timestamp(self._clock()),
            severity=match.severity,
            evidence_strength=match.evidence_strength,
            source_type=match.source_type,
            source_names=match.source_names,
            explanation=match.explanation,
            recommended_action=match.recommended_action,
            evidence=match.evidence,
        )
        self._incident_results[incident_id] = result
        if len(self._incident_results) > self._max_incident_results:
            self._incident_results.popitem(last=False)
        return result


def _positive_int(value: object, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer.")


def _severity_rank(severity: Severity) -> int:
    return {
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }[severity]
