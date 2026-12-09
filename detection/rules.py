"""Rule contracts, configuration validation, and incremental correlation rules."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta
import hashlib
import json
import math
from pathlib import Path
import re
from types import MappingProxyType
from typing import Protocol
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from core.event_schema import EventType, NormalizedEvent, SourceType
from detection.risk_assessment import EvidenceStrength, Severity, assess_evidence_strength, assess_severity

MAX_GROUPS_PER_RULE = 512
MAX_EVENTS_PER_GROUP = 2000
MAX_RELATED_EVENT_IDS = 100
_RULE_IDS = {
    "AUTH_FAILED_BURST",
    "AUTH_MULTIPLE_ACCOUNTS",
    "LOGIN_OUTSIDE_EXPECTED_HOURS",
    "RESOURCE_USAGE_SUSTAINED",
    "PROCESS_INDICATOR",
}


def _boolean(value: object, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean.")
    return value


def _integer(value: object, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer between {minimum} and {maximum}.")
    return value


def _percent(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 100:
        raise ValueError(f"{name} must be a number between 0 and 100.")
    return float(value)


def _severity(value: object, name: str) -> Severity:
    try:
        selected = value if isinstance(value, Severity) else Severity(str(value).upper())
    except ValueError as exc:
        raise ValueError(f"{name} must be LOW, MEDIUM, or HIGH.") from exc
    if selected == Severity.CRITICAL:
        raise ValueError("CRITICAL is reserved for future validated evidence.")
    return selected


def _text_list(value: object, name: str, maximum: int = 100) -> tuple[str, ...]:
    if not isinstance(value, (tuple, list)) or len(value) > maximum:
        raise ValueError(f"{name} must be a list with at most {maximum} items.")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item.strip()) > 260:
            raise ValueError(f"Every {name} entry must be 1â260 characters.")
        result.append(item.strip())
    if len({item.casefold() for item in result}) != len(result):
        raise ValueError(f"{name} entries must be unique.")
    return tuple(result)


def _clock(value: object, name: str) -> time:
    if not isinstance(value, str) or not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", value):
        raise ValueError(f"{name} must use 24-hour HH:MM format.")
    hour, minute = (int(part) for part in value.split(":"))
    return time(hour, minute)


@dataclass(frozen=True, slots=True)
class FailedLoginBurstConfig:
    enabled: bool = True
    threshold: int = 5
    window_seconds: int = 60
    severity: Severity = Severity.MEDIUM

    def __post_init__(self) -> None:
        _boolean(self.enabled, "enabled")
        _integer(self.threshold, "threshold", 2, 10000)
        _integer(self.window_seconds, "window_seconds", 1, 86400)
        object.__setattr__(self, "severity", _severity(self.severity, "severity"))


@dataclass(frozen=True, slots=True)
class MultipleAccountsConfig:
    enabled: bool = True
    minimum_attempts: int = 5
    minimum_unique_usernames: int = 3
    window_seconds: int = 60
    severity: Severity = Severity.MEDIUM

    def __post_init__(self) -> None:
        _boolean(self.enabled, "enabled")
        _integer(self.minimum_attempts, "minimum_attempts", 2, 10000)
        _integer(self.minimum_unique_usernames, "minimum_unique_usernames", 2, 10000)
        if self.minimum_unique_usernames > self.minimum_attempts:
            raise ValueError("minimum_unique_usernames cannot exceed minimum_attempts.")
        _integer(self.window_seconds, "window_seconds", 1, 86400)
        object.__setattr__(self, "severity", _severity(self.severity, "severity"))


@dataclass(frozen=True, slots=True)
class LoginTimingConfig:
    enabled: bool = False
    expected_start: str = "08:00"
    expected_end: str = "18:00"
    timezone_name: str = "UTC"
    severity: Severity = Severity.LOW

    def __post_init__(self) -> None:
        _boolean(self.enabled, "enabled")
        start = _clock(self.expected_start, "expected_start")
        end = _clock(self.expected_end, "expected_end")
        if start == end:
            raise ValueError("expected_start and expected_end must differ.")
        if not isinstance(self.timezone_name, str) or not self.timezone_name.strip():
            raise ValueError("timezone_name must be non-empty text.")
        try:
            ZoneInfo(self.timezone_name.strip())
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError("timezone_name must be a supported IANA time zone.") from exc
        object.__setattr__(self, "timezone_name", self.timezone_name.strip())
        object.__setattr__(self, "severity", _severity(self.severity, "severity"))


@dataclass(frozen=True, slots=True)
class ResourceAnomalyConfig:
    enabled: bool = True
    cpu_threshold_percent: float = 90.0
    memory_threshold_percent: float = 90.0
    sustained_seconds: int = 120
    minimum_samples: int = 3
    max_sample_gap_seconds: int = 60
    severity: Severity = Severity.LOW

    def __post_init__(self) -> None:
        _boolean(self.enabled, "enabled")
        object.__setattr__(self, "cpu_threshold_percent", _percent(self.cpu_threshold_percent, "cpu_threshold_percent"))
        object.__setattr__(self, "memory_threshold_percent", _percent(self.memory_threshold_percent, "memory_threshold_percent"))
        _integer(self.sustained_seconds, "sustained_seconds", 0, 86400)
        _integer(self.minimum_samples, "minimum_samples", 1, 10000)
        _integer(self.max_sample_gap_seconds, "max_sample_gap_seconds", 1, 3600)
        if self.minimum_samples == 1 and self.sustained_seconds != 0:
            raise ValueError("minimum_samples=1 requires sustained_seconds=0 to allow a single-sample match.")
        object.__setattr__(self, "severity", _severity(self.severity, "severity"))


@dataclass(frozen=True, slots=True)
class ProcessIndicatorConfig:
    enabled: bool = False
    process_names: tuple[str, ...] = ()
    executable_path_prefixes: tuple[str, ...] = ()
    severity: Severity = Severity.LOW

    def __post_init__(self) -> None:
        _boolean(self.enabled, "enabled")
        object.__setattr__(self, "process_names", _text_list(self.process_names, "process_names"))
        object.__setattr__(self, "executable_path_prefixes", _text_list(self.executable_path_prefixes, "executable_path_prefixes"))
        if self.enabled and not (self.process_names or self.executable_path_prefixes):
            raise ValueError("an enabled process indicator rule requires an explicit indicator.")
        object.__setattr__(self, "severity", _severity(self.severity, "severity"))


@dataclass(frozen=True, slots=True)
class RuleMatch:
    rule_id: str
    rule_name: str
    incident_key: str
    incident_seed_event_id: str
    related_event_ids: tuple[str, ...]
    source_type: SourceType
    source_names: tuple[str, ...]
    severity: Severity
    evidence_strength: EvidenceStrength
    explanation: str
    recommended_action: str
    evidence: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.related_event_ids:
            raise ValueError("a detection match must reference at least one event.")
        object.__setattr__(self, "evidence", MappingProxyType(dict(self.evidence)))


class DetectionRule(Protocol):
    """Incremental event rule contract."""

    rule_id: str
    name: str
    enabled: bool

    def process(self, event: NormalizedEvent) -> Sequence[RuleMatch]: ...
    def reset(self) -> None: ...


@dataclass(slots=True)
class _WindowBucket:
    keys: list[tuple[datetime, str]] = field(default_factory=list)
    events: list[NormalizedEvent] = field(default_factory=list)
    watermark: datetime | None = None
    active: bool = False
    incident_seed: str | None = None
    active_severity: Severity | None = None


class _WindowedRule:
    def __init__(self) -> None:
        self._groups: OrderedDict[tuple[object, ...], _WindowBucket] = OrderedDict()

    def _window_for(self, key: tuple[object, ...], event: NormalizedEvent, seconds: int) -> tuple[_WindowBucket, tuple[NormalizedEvent, ...], bool]:
        bucket = self._groups.get(key)
        if bucket is None:
            bucket = _WindowBucket()
            self._groups[key] = bucket
            if len(self._groups) > MAX_GROUPS_PER_RULE:
                self._groups.popitem(last=False)
        else:
            self._groups.move_to_end(key)
        late = bucket.watermark is not None and event.timestamp < bucket.watermark
        pair = (event.timestamp, event.event_id)
        index = bisect_right(bucket.keys, pair)
        bucket.keys.insert(index, pair)
        bucket.events.insert(index, event)
        if bucket.watermark is None or event.timestamp > bucket.watermark:
            bucket.watermark = event.timestamp
        cutoff = bucket.watermark - timedelta(seconds=seconds)
        prune = bisect_left(bucket.keys, (cutoff, ""))
        if prune:
            del bucket.keys[:prune]
            del bucket.events[:prune]
        if len(bucket.events) > MAX_EVENTS_PER_GROUP:
            overflow = len(bucket.events) - MAX_EVENTS_PER_GROUP
            del bucket.keys[:overflow]
            del bucket.events[:overflow]
        start = event.timestamp - timedelta(seconds=seconds)
        left = bisect_left(bucket.keys, (start, ""))
        right = bisect_right(bucket.keys, (event.timestamp, chr(0x10FFFF)))
        return bucket, tuple(bucket.events[left:right]), late

    @staticmethod
    def _clear(bucket: _WindowBucket) -> None:
        bucket.active = False
        bucket.incident_seed = None
        bucket.active_severity = None

    def _make_match(self, key: tuple[object, ...], events: Sequence[NormalizedEvent], evidence: Mapping[str, object], severity: Severity, explanation: str, action: str, seed: str | None = None) -> RuleMatch:
        scope = _stable_key(self.rule_id, *key)
        selected_events = events[-MAX_RELATED_EVENT_IDS:]
        return RuleMatch(
            rule_id=self.rule_id,
            rule_name=self.name,
            incident_key=scope,
            incident_seed_event_id=seed or events[0].event_id,
            related_event_ids=tuple(item.event_id for item in selected_events),
            source_type=events[-1].source_type,
            source_names=tuple(sorted({item.source for item in selected_events})),
            severity=severity,
            evidence_strength=assess_evidence_strength(self.rule_id, evidence),
            explanation=explanation,
            recommended_action=action,
            evidence=evidence,
        )

    def reset(self) -> None:
        self._groups.clear()


class FailedLoginBurstRule(_WindowedRule):
    rule_id = "AUTH_FAILED_BURST"
    name = "Repeated failed logins"

    def __init__(self, config: FailedLoginBurstConfig | None = None) -> None:
        super().__init__()
        self.config = config or FailedLoginBurstConfig()
        self.enabled = self.config.enabled

    def process(self, event: NormalizedEvent) -> Sequence[RuleMatch]:
        if not self.enabled or event.event_type != EventType.LOGIN_FAILURE:
            return ()
        host = event.hostname.casefold() if event.hostname else None
        scopes: list[tuple[str, tuple[object, ...]]] = []
        if event.username:
            scopes.append(("account", (event.source_type.value, host, "account", event.username.casefold())))
        if event.source_ip:
            scopes.append(("source", (event.source_type.value, host, "source", event.source_ip)))
        if not scopes:
            return ()
        evaluated = []
        for label, key in scopes:
            bucket, window, late = self._window_for(key, event, self.config.window_seconds)
            evaluated.append((label, key, bucket, window, len(window) >= self.config.threshold, late))
        existing = any(qualifies and bucket.active for _, _, bucket, _, qualifies, _ in evaluated)
        candidates: list[tuple[int, RuleMatch, bool]] = []
        for priority, (label, key, bucket, window, qualifies, late) in enumerate(evaluated):
            if not qualifies:
                if not late:
                    self._clear(bucket)
                continue
            evidence = {
                "event_count": len(window),
                "threshold": self.config.threshold,
                "window_seconds": self.config.window_seconds,
                "grouping": label,
            }
            severity = assess_severity(self.rule_id, evidence, self.config.severity)
            if not bucket.active:
                bucket.active = True
                bucket.incident_seed = window[0].event_id
                bucket.active_severity = severity
                is_upgrade = False
            elif bucket.active_severity is not None and _rank(severity) > _rank(bucket.active_severity):
                bucket.active_severity = severity
                is_upgrade = True
            else:
                continue
            match = self._make_match(
                key, window, evidence, severity,
                f"{len(window)} failed login attempts were detected for the same {label} within {self.config.window_seconds} seconds.",
                "Review the referenced sign-in records and verify the activity with the account owner or system administrator.",
                seed=bucket.incident_seed,
            )
            candidates.append((priority, match, is_upgrade))
        if existing:
            return tuple(match for _, match, upgrade in candidates if upgrade)[:1]
        if not candidates:
            return ()
        candidates.sort(key=lambda item: item[0])
        return (candidates[0][1],)


class MultipleAccountsRule(_WindowedRule):
    rule_id = "AUTH_MULTIPLE_ACCOUNTS"
    name = "Multiple accounts from one source"

    def __init__(self, config: MultipleAccountsConfig | None = None) -> None:
        super().__init__()
        self.config = config or MultipleAccountsConfig()
        self.enabled = self.config.enabled

    def process(self, event: NormalizedEvent) -> Sequence[RuleMatch]:
        if not self.enabled or event.event_type != EventType.LOGIN_FAILURE or not event.source_ip:
            return ()
        key = (event.source_type.value, event.hostname.casefold() if event.hostname else None, event.source_ip)
        bucket, window, late = self._window_for(key, event, self.config.window_seconds)
        usernames = {item.username.casefold() for item in window if item.username}
        qualifies = len(window) >= self.config.minimum_attempts and len(usernames) >= self.config.minimum_unique_usernames
        if not qualifies:
            if not late:
                self._clear(bucket)
            return ()
        evidence = {
            "event_count": len(window),
            "minimum_attempts": self.config.minimum_attempts,
            "unique_usernames": len(usernames),
            "minimum_unique_usernames": self.config.minimum_unique_usernames,
            "window_seconds": self.config.window_seconds,
            "grouping": "source",
        }
        severity = assess_severity(self.rule_id, evidence, self.config.severity)
        if bucket.active:
            if bucket.active_severity is None or _rank(severity) <= _rank(bucket.active_severity):
                return ()
        else:
            bucket.active = True
            bucket.incident_seed = window[0].event_id
        bucket.active_severity = severity
        return (
            self._make_match(
                key, window, evidence, severity,
                f"{len(window)} failed login attempts across {len(usernames)} usernames were detected from one source within {self.config.window_seconds} seconds; this is a possible password-spraying pattern, not proof of an attack.",
                "Review the referenced failures, confirm the source and account activity, and consider the organization's documented response process.",
                seed=bucket.incident_seed,
            ),
        )


class SuspiciousLoginTimingRule:
    rule_id = "LOGIN_OUTSIDE_EXPECTED_HOURS"
    name = "Login outside expected hours"

    def __init__(self, config: LoginTimingConfig | None = None) -> None:
        self.config = config or LoginTimingConfig()
        self.enabled = self.config.enabled
        self._start = _clock(self.config.expected_start, "expected_start")
        self._end = _clock(self.config.expected_end, "expected_end")
        self._timezone = ZoneInfo(self.config.timezone_name)

    def process(self, event: NormalizedEvent) -> Sequence[RuleMatch]:
        if not self.enabled or event.event_type not in {EventType.LOGIN_SUCCESS, EventType.LOGIN_FAILURE}:
            return ()
        local = event.timestamp.astimezone(self._timezone)
        wall = local.timetz().replace(tzinfo=None)
        within = self._start <= wall < self._end if self._start < self._end else wall >= self._start or wall < self._end
        if within:
            return ()
        evidence = {
            "event_count": 1,
            "event_local_time": local.strftime("%Y-%m-%d %H:%M:%S"),
            "expected_start": self.config.expected_start,
            "expected_end": self.config.expected_end,
            "timezone": self.config.timezone_name,
            "event_type": event.event_type.value,
        }
        return (
            RuleMatch(
                rule_id=self.rule_id,
                rule_name=self.name,
                incident_key=_stable_key(self.rule_id, event.source_type.value, event.hostname or "", event.event_id),
                incident_seed_event_id=event.event_id,
                related_event_ids=(event.event_id,),
                source_type=event.source_type,
                source_names=(event.source,),
                severity=assess_severity(self.rule_id, evidence, self.config.severity),
                evidence_strength=assess_evidence_strength(self.rule_id, evidence),
                explanation=f"A {event.event_type.value.casefold().replace('_', ' ')} was recorded at {evidence['event_local_time']} {self.config.timezone_name}, outside the configured expected range {self.config.expected_start}â{self.config.expected_end}.",
                recommended_action="Confirm whether the account owner expected this sign-in at that time; an out-of-hours event alone is not evidence of compromise.",
                evidence=evidence,
            ),
        )

    def reset(self) -> None:
        return None


@dataclass(slots=True)
class _ResourceBucket:
    events: list[NormalizedEvent] = field(default_factory=list)
    active: bool = False
    seed: str | None = None
    latest: datetime | None = None


class SustainedResourceRule:
    rule_id = "RESOURCE_USAGE_SUSTAINED"
    name = "Sustained resource anomaly"

    def __init__(self, config: ResourceAnomalyConfig | None = None) -> None:
        self.config = config or ResourceAnomalyConfig()
        self.enabled = self.config.enabled
        self._groups: OrderedDict[tuple[object, ...], _ResourceBucket] = OrderedDict()

    def process(self, event: NormalizedEvent) -> Sequence[RuleMatch]:
        if not self.enabled or event.event_type != EventType.RESOURCE_UPDATE:
            return ()
        matches: list[RuleMatch] = []
        for metric, threshold in (("cpu_percent", self.config.cpu_threshold_percent), ("memory_percent", self.config.memory_threshold_percent)):
            value = _valid_percent(event.metadata.get(metric))
            if value is None:
                continue
            key = (event.source_type.value, event.hostname.casefold() if event.hostname else None, metric)
            bucket = self._groups.get(key)
            if bucket is None:
                bucket = _ResourceBucket()
                self._groups[key] = bucket
                if len(self._groups) > MAX_GROUPS_PER_RULE:
                    self._groups.popitem(last=False)
            else:
                self._groups.move_to_end(key)
            if bucket.latest is not None and event.timestamp < bucket.latest:
                continue
            if bucket.latest is not None and (event.timestamp - bucket.latest).total_seconds() > self.config.max_sample_gap_seconds:
                self._clear(bucket)
            bucket.latest = event.timestamp
            if value <= threshold:
                self._clear(bucket)
                bucket.latest = event.timestamp
                continue
            bucket.events.append(event)
            horizon = max(self.config.sustained_seconds, self.config.max_sample_gap_seconds) + self.config.max_sample_gap_seconds
            cutoff = event.timestamp - timedelta(seconds=horizon)
            while bucket.events and bucket.events[0].timestamp < cutoff:
                bucket.events.pop(0)
            if len(bucket.events) > MAX_EVENTS_PER_GROUP:
                del bucket.events[: len(bucket.events) - MAX_EVENTS_PER_GROUP]
            span = (bucket.events[-1].timestamp - bucket.events[0].timestamp).total_seconds()
            qualifies = len(bucket.events) >= self.config.minimum_samples and span >= self.config.sustained_seconds
            if not qualifies or bucket.active:
                continue
            bucket.active = True
            bucket.seed = bucket.events[0].event_id
            evidence = {
                "metric": metric,
                "threshold_percent": threshold,
                "sample_count": len(bucket.events),
                "minimum_samples": self.config.minimum_samples,
                "sustained_seconds": int(span),
                "required_sustained_seconds": self.config.sustained_seconds,
                "maximum_sample_gap_seconds": self.config.max_sample_gap_seconds,
                "latest_percent": value,
            }
            related = tuple(bucket.events[-MAX_RELATED_EVENT_IDS:])
            matches.append(
                RuleMatch(
                    rule_id=self.rule_id,
                    rule_name=self.name,
                    incident_key=_stable_key(self.rule_id, *key),
                    incident_seed_event_id=bucket.seed,
                    related_event_ids=tuple(item.event_id for item in related),
                    source_type=event.source_type,
                    source_names=tuple(sorted({item.source for item in related})),
                    severity=assess_severity(self.rule_id, evidence, self.config.severity),
                    evidence_strength=assess_evidence_strength(self.rule_id, evidence),
                    explanation=f"{metric.replace('_', ' ')} stayed above {threshold:g}% for at least {int(span)} seconds across {len(bucket.events)} samples; this is an operational resource indicator, not a confirmed attack.",
                    recommended_action="Review the host's workload and the referenced measurements for an expected application, update, or resource-intensive task.",
                    evidence=evidence,
                )
            )
        return tuple(matches)

    def reset(self) -> None:
        self._groups.clear()

    @staticmethod
    def _clear(bucket: _ResourceBucket) -> None:
        bucket.events.clear()
        bucket.active = False
        bucket.seed = None


class ProcessIndicatorRule:
    rule_id = "PROCESS_INDICATOR"
    name = "Configured process indicator"

    def __init__(self, config: ProcessIndicatorConfig | None = None) -> None:
        self.config = config or ProcessIndicatorConfig()
        self.enabled = self.config.enabled
        self._names = {name.casefold() for name in self.config.process_names}
        self._prefixes = {_path(prefix) for prefix in self.config.executable_path_prefixes}

    def process(self, event: NormalizedEvent) -> Sequence[RuleMatch]:
        if not self.enabled or event.event_type != EventType.PROCESS_START:
            return ()
        field_name = None
        if event.process_name and event.process_name.casefold() in self._names:
            field_name = "process_name"
        raw_path = event.metadata.get("executable_path")
        path = _path(raw_path) if isinstance(raw_path, str) else None
        if field_name is None and path is not None and any(path.startswith(prefix) for prefix in self._prefixes):
            field_name = "metadata.executable_path"
        if field_name is None:
            return ()
        evidence = {"matched_field": field_name, "match_type": "explicit_configured_indicator"}
        return (
            RuleMatch(
                rule_id=self.rule_id,
                rule_name=self.name,
                incident_key=_stable_key(self.rule_id, event.source_type.value, event.hostname or "", event.event_id),
                incident_seed_event_id=event.event_id,
                related_event_ids=(event.event_id,),
                source_type=event.source_type,
                source_names=(event.source,),
                severity=assess_severity(self.rule_id, evidence, self.config.severity),
                evidence_strength=assess_evidence_strength(self.rule_id, evidence),
                explanation=f"An explicit configured process indicator matched {field_name}; an unfamiliar name or path by itself is not a match.",
                recommended_action="Verify the configured indicator, process owner, and binary provenance using approved local review tools; do not terminate a process based on this result.",
                evidence=evidence,
            ),
        )

    def reset(self) -> None:
        return None


class RuleRegistry:
    """Unique registry of configured rules."""

    def __init__(self, rules: Sequence[DetectionRule] = ()) -> None:
        self._rules: dict[str, DetectionRule] = {}
        for rule in rules:
            self.register(rule)

    def register(self, rule: DetectionRule) -> None:
        rule_id = getattr(rule, "rule_id", None)
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError("every rule must have a non-empty rule_id.")
        if rule_id in self._rules:
            raise ValueError(f"rule_id is already registered: {rule_id}.")
        if not isinstance(getattr(rule, "name", None), str) or not rule.name.strip():
            raise ValueError("every rule must have a non-empty name.")
        if not isinstance(getattr(rule, "enabled", None), bool):
            raise ValueError("every rule must expose a boolean enabled value.")
        if not callable(getattr(rule, "process", None)) or not callable(getattr(rule, "reset", None)):
            raise TypeError("rules must implement process() and reset().")
        self._rules[rule_id] = rule

    def get(self, rule_id: str) -> DetectionRule:
        return self._rules[rule_id]

    @property
    def rules(self) -> tuple[DetectionRule, ...]:
        return tuple(self._rules.values())

    @property
    def enabled_rules(self) -> tuple[DetectionRule, ...]:
        return tuple(rule for rule in self._rules.values() if rule.enabled)

    @property
    def rule_ids(self) -> tuple[str, ...]:
        return tuple(self._rules)


def load_rule_configuration(path: Path | str | None = None) -> dict[str, object]:
    """Load editable JSON rule configuration."""
    if path is None:
        from config.settings import load_settings
        config_path = load_settings().project_root / "config" / "detection_rules.json"
    else:
        config_path = Path(path)
    try:
        payload = json.loads(config_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError("Could not read detection rule configuration.") from exc
    except json.JSONDecodeError as exc:
        raise ValueError("Detection rule configuration must be valid JSON.") from exc
    if (
        not isinstance(payload, Mapping)
        or set(payload) != {"version", "rules"}
        or type(payload.get("version")) is not int
        or payload.get("version") != 1
    ):
        raise ValueError("Detection rule configuration version must equal 1.")
    rules = payload.get("rules")
    if not isinstance(rules, Mapping) or set(rules) != _RULE_IDS:
        raise ValueError("Configuration must define exactly the five supported rule IDs.")
    return dict(payload)


def build_default_registry(configuration: Mapping[str, object] | None = None) -> RuleRegistry:
    """Build rules from the JSON defaults or a validated configuration mapping."""
    payload = load_rule_configuration() if configuration is None else dict(configuration)
    if (
        set(payload) != {"version", "rules"}
        or type(payload.get("version")) is not int
        or payload.get("version") != 1
    ):
        raise ValueError("Detection rule configuration version must equal 1.")
    raw = payload.get("rules")
    if not isinstance(raw, Mapping) or set(raw) != _RULE_IDS:
        raise ValueError("Configuration must define exactly the five supported rule IDs.")
    burst = _rule_object(raw, "AUTH_FAILED_BURST", {"enabled", "threshold", "window_seconds", "severity"})
    multiple = _rule_object(raw, "AUTH_MULTIPLE_ACCOUNTS", {"enabled", "minimum_attempts", "minimum_unique_usernames", "window_seconds", "severity"})
    timing = _rule_object(raw, "LOGIN_OUTSIDE_EXPECTED_HOURS", {"enabled", "expected_start", "expected_end", "timezone_name", "severity"})
    resource = _rule_object(raw, "RESOURCE_USAGE_SUSTAINED", {"enabled", "cpu_threshold_percent", "memory_threshold_percent", "sustained_seconds", "minimum_samples", "max_sample_gap_seconds", "severity"})
    process = _rule_object(raw, "PROCESS_INDICATOR", {"enabled", "process_names", "executable_path_prefixes", "severity"})
    return RuleRegistry((
        FailedLoginBurstRule(FailedLoginBurstConfig(
            enabled=burst.get("enabled", True), threshold=burst.get("threshold", 5),
            window_seconds=burst.get("window_seconds", 60), severity=burst.get("severity", "MEDIUM"),
        )),
        MultipleAccountsRule(MultipleAccountsConfig(
            enabled=multiple.get("enabled", True), minimum_attempts=multiple.get("minimum_attempts", 5),
            minimum_unique_usernames=multiple.get("minimum_unique_usernames", 3),
            window_seconds=multiple.get("window_seconds", 60), severity=multiple.get("severity", "MEDIUM"),
        )),
        SuspiciousLoginTimingRule(LoginTimingConfig(
            enabled=timing.get("enabled", False), expected_start=timing.get("expected_start", "08:00"),
            expected_end=timing.get("expected_end", "18:00"), timezone_name=timing.get("timezone_name", "UTC"),
            severity=timing.get("severity", "LOW"),
        )),
        SustainedResourceRule(ResourceAnomalyConfig(
            enabled=resource.get("enabled", True), cpu_threshold_percent=resource.get("cpu_threshold_percent", 90.0),
            memory_threshold_percent=resource.get("memory_threshold_percent", 90.0),
            sustained_seconds=resource.get("sustained_seconds", 120), minimum_samples=resource.get("minimum_samples", 3),
            max_sample_gap_seconds=resource.get("max_sample_gap_seconds", 60), severity=resource.get("severity", "LOW"),
        )),
        ProcessIndicatorRule(ProcessIndicatorConfig(
            enabled=process.get("enabled", False),
            process_names=_text_list(process.get("process_names", []), "process_names"),
            executable_path_prefixes=_text_list(process.get("executable_path_prefixes", []), "executable_path_prefixes"),
            severity=process.get("severity", "LOW"),
        )),
    ))


def _rule_object(rules: Mapping[object, object], rule_id: str, allowed: set[str]) -> Mapping[str, object]:
    value = rules.get(rule_id)
    if not isinstance(value, Mapping):
        raise ValueError(f"Configuration for {rule_id} must be an object.")
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"Unsupported configuration keys for {rule_id}: " + ", ".join(sorted(str(item) for item in unknown)))
    return value


def _stable_key(*parts: object) -> str:
    value = json.dumps(parts, separators=(",", ":"), ensure_ascii=True, default=str)
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _rank(value: Severity) -> int:
    return {Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}[value]


def _valid_percent(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 100:
        return None
    return float(value)


def _path(value: str) -> str:
    return value.strip().replace("/", "\\").casefold()
