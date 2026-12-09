"""Immutable structured result emitted by the detection engine."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType

from core.event_schema import SourceType, format_timestamp, parse_timestamp
from detection.risk_assessment import EvidenceStrength, Severity


@dataclass(frozen=True, slots=True)
class DetectionResult:
    detection_id: str
    incident_id: str
    rule_id: str
    rule_name: str
    related_event_ids: tuple[str, ...]
    detected_at: datetime
    severity: Severity
    evidence_strength: EvidenceStrength
    source_type: SourceType
    source_names: tuple[str, ...]
    explanation: str
    recommended_action: str
    evidence: Mapping[str, object] = field(default_factory=dict)
    updated_at: datetime | None = None

    def __post_init__(self) -> None:
        for name in ("detection_id", "incident_id", "rule_id", "rule_name", "explanation", "recommended_action"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be non-empty text.")
            object.__setattr__(self, name, value.strip())
        event_ids = tuple(self.related_event_ids)
        if not event_ids or any(not isinstance(item, str) or not item for item in event_ids):
            raise ValueError("related_event_ids must contain at least one event ID.")
        object.__setattr__(self, "related_event_ids", tuple(dict.fromkeys(event_ids)))
        object.__setattr__(self, "source_names", tuple(sorted(set(self.source_names))))
        object.__setattr__(self, "detected_at", parse_timestamp(self.detected_at))
        if self.updated_at is not None:
            object.__setattr__(self, "updated_at", parse_timestamp(self.updated_at))
        if not isinstance(self.severity, Severity):
            object.__setattr__(self, "severity", Severity(str(self.severity).upper()))
        if not isinstance(self.evidence_strength, EvidenceStrength):
            object.__setattr__(
                self, "evidence_strength", EvidenceStrength(str(self.evidence_strength).upper())
            )
        if not isinstance(self.source_type, SourceType):
            object.__setattr__(self, "source_type", SourceType(str(self.source_type).upper()))
        if not isinstance(self.evidence, Mapping):
            raise ValueError("evidence must be a mapping.")
        object.__setattr__(self, "evidence", MappingProxyType(dict(self.evidence)))

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-ready representation with explicit provenance."""
        return {
            "detection_id": self.detection_id,
            "incident_id": self.incident_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "related_event_ids": list(self.related_event_ids),
            "detected_at": format_timestamp(self.detected_at),
            "updated_at": format_timestamp(self.updated_at) if self.updated_at else None,
            "severity": self.severity.value,
            "evidence_strength": self.evidence_strength.value,
            "source_type": self.source_type.value,
            "source_names": list(self.source_names),
            "explanation": self.explanation,
            "recommended_action": self.recommended_action,
            "evidence": dict(self.evidence),
        }
