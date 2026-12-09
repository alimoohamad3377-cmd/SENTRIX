"""Deterministic unit tests for Phase 4 detection rules and engine."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import uuid

import pytest

from core.event_schema import EventCategory, EventType, NormalizedEvent, SourceType
from detection.detection_engine import DetectionEngine
from detection.risk_assessment import EvidenceStrength, Severity, assess_severity
from detection.rules import (
    FailedLoginBurstConfig,
    LoginTimingConfig,
    MultipleAccountsConfig,
    ProcessIndicatorConfig,
    ProcessIndicatorRule,
    ResourceAnomalyConfig,
    RuleRegistry,
    SustainedResourceRule,
    SuspiciousLoginTimingRule,
)


START = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)


def make_event(
    event_type: EventType = EventType.LOGIN_FAILURE,
    *,
    index: int = 0,
    at: datetime | None = None,
    username: str | None = "alice",
    source_ip: str | None = "203.0.113.10",
    source_type: SourceType = SourceType.REAL,
    hostname: str | None = "host-a",
    process_name: str | None = None,
    metadata: dict[str, object] | None = None,
    source: str = "windows_security_log",
) -> NormalizedEvent:
    categories = {
        EventType.LOGIN_SUCCESS: EventCategory.AUTHENTICATION,
        EventType.LOGIN_FAILURE: EventCategory.AUTHENTICATION,
        EventType.PROCESS_START: EventCategory.PROCESS,
        EventType.PROCESS_STOP: EventCategory.PROCESS,
        EventType.RESOURCE_UPDATE: EventCategory.RESOURCE,
        EventType.LOGOUT: EventCategory.AUTHENTICATION,
        EventType.SYSTEM_WARNING: EventCategory.SYSTEM,
        EventType.SIMULATION_MARKER: EventCategory.SIMULATION,
    }
    status = "FAILURE" if event_type == EventType.LOGIN_FAILURE else None
    return NormalizedEvent(
        event_id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"{source_type}:{source}:{index}:{at}")),
        event_type=event_type,
        category=categories[event_type],
        source=source,
        source_type=source_type,
        timestamp=at or START,
        description=f"Deterministic {event_type.value} fixture.",
        hostname=hostname,
        username=username,
        source_ip=source_ip,
        process_name=process_name,
        process_id=100 + index if event_type in {EventType.PROCESS_START, EventType.PROCESS_STOP} else None,
        status=status,
        metadata=metadata or {},
    )


def burst_events(
    count: int,
    *,
    every_seconds: int = 10,
    username: str | None = "alice",
    source_ip: str | None = "203.0.113.10",
    source_type: SourceType = SourceType.REAL,
    first_index: int = 0,
    first_time: datetime = START,
) -> list[NormalizedEvent]:
    return [
        make_event(
            index=first_index + offset,
            at=first_time + timedelta(seconds=offset * every_seconds),
            username=username,
            source_ip=source_ip,
            source_type=source_type,
        )
        for offset in range(count)
    ]


def fixed_engine(**kwargs: object) -> DetectionEngine:
    ids = iter(f"detection-{index}" for index in range(10000))
    return DetectionEngine(
        clock=lambda: START + timedelta(hours=1),
        id_factory=lambda: next(ids),
        **kwargs,
    )


def test_failed_login_threshold_and_inclusive_time_boundary() -> None:
    engine = fixed_engine()
    events = burst_events(5, every_seconds=15)

    assert engine.evaluate(events[:4]) == []
    result = engine.evaluate(events[4:])

    assert len(result) == 1
    detection = result[0]
    assert detection.rule_id == "AUTH_FAILED_BURST"
    assert detection.rule_name == "Repeated failed logins"
    assert detection.related_event_ids == tuple(event.event_id for event in events)
    assert detection.severity == Severity.MEDIUM
    assert detection.evidence_strength == EvidenceStrength.MEDIUM
    assert detection.source_type == SourceType.REAL
    assert detection.evidence["event_count"] == 5
    assert detection.evidence["window_seconds"] == 60
    assert detection.explanation == "5 failed login attempts were detected for the same account within 60 seconds."


def test_failed_login_outside_window_does_not_match_and_missing_ids_are_ignored() -> None:
    engine = fixed_engine()
    events = [burst_events(1)[0], *burst_events(4, every_seconds=10, first_index=1, first_time=START + timedelta(seconds=61))]
    no_identifiers = [
        make_event(index=10 + i, username=None, source_ip=None, at=START + timedelta(seconds=i))
        for i in range(6)
    ]

    assert engine.evaluate(events) == []
    assert engine.evaluate(no_identifiers) == []


def test_failed_login_groups_by_account_or_falls_back_to_source() -> None:
    by_account = fixed_engine()
    events = burst_events(5, source_ip=None)
    assert len(by_account.evaluate(events)) == 1
    assert by_account.evaluate(burst_events(1, source_ip="198.51.100.8", first_index=100)) == []

    by_source = fixed_engine()
    source_only = burst_events(5, username=None)
    result = by_source.evaluate(source_only)
    assert len(result) == 1
    assert result[0].evidence["grouping"] == "source"


def test_authentication_correlation_never_mixes_real_and_simulated() -> None:
    engine = fixed_engine()
    mixed = [
        *burst_events(3, source_type=SourceType.REAL, first_index=0),
        *burst_events(3, source_type=SourceType.SIMULATED, first_index=100),
    ]
    assert engine.evaluate(mixed) == []
    assert engine.evaluate(burst_events(2, source_type=SourceType.SIMULATED, first_index=200)) == []


def test_active_failed_login_incident_deduplicates_and_updates_severity() -> None:
    engine = fixed_engine()
    first = burst_events(5, every_seconds=5)
    initial = engine.evaluate(first)
    assert len(initial) == 1
    detection_id = initial[0].detection_id
    incident_id = initial[0].incident_id
    assert initial[0].severity == Severity.MEDIUM

    next_attempts = burst_events(
        5, every_seconds=1, first_index=5, first_time=START + timedelta(seconds=25)
    )
    upgrade = engine.evaluate(next_attempts)
    assert len(upgrade) == 1
    assert upgrade[0].detection_id == detection_id
    assert upgrade[0].incident_id == incident_id
    assert upgrade[0].severity == Severity.HIGH
    assert upgrade[0].updated_at is not None
    assert len(engine.evaluate(next_attempts)) == 0


def test_engine_emits_simulated_detection_with_simulated_provenance() -> None:
    engine = fixed_engine()
    result = engine.evaluate(
        burst_events(5, source_type=SourceType.SIMULATED, first_index=500)
    )
    assert len(result) == 1
    assert result[0].source_type == SourceType.SIMULATED
    assert result[0].rule_id == "AUTH_FAILED_BURST"


def test_multiple_accounts_same_source_reports_possible_spraying_pattern() -> None:
    engine = fixed_engine()
    events = [
        make_event(index=i, username=f"user{i % 3}", at=START + timedelta(seconds=i * 10))
        for i in range(5)
    ]
    detections = engine.evaluate(events)

    result = next(item for item in detections if item.rule_id == "AUTH_MULTIPLE_ACCOUNTS")
    assert result.severity == Severity.MEDIUM
    assert result.evidence["unique_usernames"] == 3
    assert "possible password-spraying pattern" in result.explanation
    assert "not proof" in result.explanation


def test_multiple_account_severity_escalates_on_stronger_documented_evidence() -> None:
    engine = fixed_engine()
    first = [
        make_event(index=i, username=f"user{i}", at=START + timedelta(seconds=i * 2))
        for i in range(5)
    ]
    initial = next(
        item for item in engine.evaluate(first)
        if item.rule_id == "AUTH_MULTIPLE_ACCOUNTS"
    )
    assert initial.severity == Severity.MEDIUM

    more = [
        make_event(index=10 + i, username=f"user{i}", at=START + timedelta(seconds=10 + i * 2))
        for i in range(5)
    ]
    updated = next(
        item for item in engine.evaluate(more)
        if item.rule_id == "AUTH_MULTIPLE_ACCOUNTS"
    )
    assert updated.detection_id == initial.detection_id
    assert updated.incident_id == initial.incident_id
    assert updated.severity == Severity.HIGH
    assert updated.evidence["event_count"] == 10
    assert updated.evidence["unique_usernames"] == 5


def test_multiple_account_rule_needs_same_source_and_available_usernames() -> None:
    engine = fixed_engine()
    no_source = [
        make_event(index=i, username=f"user{i % 3}", source_ip=None, at=START + timedelta(seconds=i))
        for i in range(6)
    ]
    different_sources = [
        make_event(index=20 + i, username=f"user{i % 3}", source_ip=f"198.51.100.{i + 1}", at=START + timedelta(seconds=i))
        for i in range(6)
    ]
    assert engine.evaluate(no_source) == []
    assert engine.evaluate(different_sources) == []


def test_multiple_account_rule_deduplicates_continuing_incident() -> None:
    engine = fixed_engine()
    events = [
        make_event(index=i, username=f"user{i % 3}", at=START + timedelta(seconds=i))
        for i in range(5)
    ]
    first = engine.evaluate(events)
    more = [
        make_event(index=20 + i, username=f"user{i % 3}", at=START + timedelta(seconds=10 + i))
        for i in range(3)
    ]
    assert len([d for d in first if d.rule_id == "AUTH_MULTIPLE_ACCOUNTS"]) == 1
    assert not [d for d in engine.evaluate(more) if d.rule_id == "AUTH_MULTIPLE_ACCOUNTS"]


def test_login_timing_is_disabled_by_default_and_checks_boundaries() -> None:
    disabled = fixed_engine()
    midnight = make_event(EventType.LOGIN_SUCCESS, index=1, at=START)
    assert disabled.evaluate([midnight]) == []

    timing = SuspiciousLoginTimingRule(
        LoginTimingConfig(enabled=True, expected_start="08:00", expected_end="18:00", timezone_name="UTC")
    )
    assert timing.process(make_event(EventType.LOGIN_SUCCESS, index=2, at=START + timedelta(hours=8))) == ()
    assert timing.process(make_event(EventType.LOGIN_SUCCESS, index=3, at=START + timedelta(hours=17, minutes=59))) == ()
    boundary = timing.process(make_event(EventType.LOGIN_FAILURE, index=4, at=START + timedelta(hours=18)))
    assert len(boundary) == 1
    assert boundary[0].severity == Severity.LOW
    assert "outside the configured expected range" in boundary[0].explanation
    assert "not evidence of compromise" in boundary[0].recommended_action


def test_login_timing_supports_overnight_range_and_simulated_provenance() -> None:
    rule = SuspiciousLoginTimingRule(
        LoginTimingConfig(enabled=True, expected_start="22:00", expected_end="06:00", timezone_name="UTC")
    )
    assert rule.process(make_event(EventType.LOGIN_SUCCESS, index=1, at=START + timedelta(hours=23))) == ()
    assert rule.process(make_event(EventType.LOGIN_SUCCESS, index=2, at=START + timedelta(hours=5))) == ()
    match = rule.process(make_event(EventType.LOGIN_SUCCESS, index=3, at=START + timedelta(hours=12), source_type=SourceType.SIMULATED, source="simulation"))
    assert match[0].source_type == SourceType.SIMULATED


def test_sustained_resource_requires_threshold_duration_and_samples() -> None:
    engine = fixed_engine()
    samples = [
        make_event(EventType.RESOURCE_UPDATE, index=i, at=START + timedelta(seconds=60 * i), username=None, source_ip=None, metadata={"cpu_percent": 91.0, "memory_percent": 20.0}, source="psutil")
        for i in range(3)
    ]
    assert engine.evaluate(samples[:2]) == []
    result = engine.evaluate(samples[2:])
    assert len(result) == 1
    assert result[0].rule_id == "RESOURCE_USAGE_SUSTAINED"
    assert result[0].severity == Severity.LOW
    assert result[0].related_event_ids == tuple(event.event_id for event in samples)
    assert result[0].evidence["metric"] == "cpu_percent"
    assert "not a confirmed attack" in result[0].explanation


def test_single_resource_sample_requires_explicit_single_sample_configuration() -> None:
    rule = SustainedResourceRule(
        ResourceAnomalyConfig(
            sustained_seconds=0,
            minimum_samples=1,
        )
    )
    event = make_event(
        EventType.RESOURCE_UPDATE,
        index=700,
        metadata={"cpu_percent": 99.0},
        source="psutil",
    )
    match = rule.process(event)
    assert len(match) == 1
    assert match[0].evidence["sample_count"] == 1
    assert match[0].severity == Severity.LOW


def test_resource_rule_ignores_isolated_boundary_and_resets_after_low_or_gap() -> None:
    rule = fixed_engine().registry.get("RESOURCE_USAGE_SUSTAINED")
    one = make_event(EventType.RESOURCE_UPDATE, index=1, metadata={"cpu_percent": 99.0}, source="psutil")
    exactly_threshold = make_event(EventType.RESOURCE_UPDATE, index=2, at=START + timedelta(seconds=1), metadata={"cpu_percent": 90.0}, source="psutil")
    assert rule.process(one) == ()
    assert rule.process(exactly_threshold) == ()

    gap_rule = fixed_engine().registry.get("RESOURCE_USAGE_SUSTAINED")
    assert gap_rule.process(make_event(EventType.RESOURCE_UPDATE, index=3, metadata={"cpu_percent": 95.0}, source="psutil")) == ()
    assert gap_rule.process(make_event(EventType.RESOURCE_UPDATE, index=4, at=START + timedelta(seconds=61), metadata={"cpu_percent": 95.0}, source="psutil")) == ()


def test_resource_deduplicates_continuing_high_period_and_provenance_isolated() -> None:
    engine = fixed_engine()
    real = [
        make_event(EventType.RESOURCE_UPDATE, index=i, at=START + timedelta(seconds=60 * i), metadata={"memory_percent": 95.0}, source="psutil")
        for i in range(3)
    ]
    sim = make_event(EventType.RESOURCE_UPDATE, index=99, at=START + timedelta(seconds=120), source_type=SourceType.SIMULATED, source="simulation", metadata={"memory_percent": 95.0})
    detections = engine.evaluate([*real[:2], sim, real[2]])
    assert len(detections) == 1
    assert detections[0].source_type == SourceType.REAL
    assert detections[0].evidence["metric"] == "memory_percent"
    assert engine.evaluate([make_event(EventType.RESOURCE_UPDATE, index=4, at=START + timedelta(seconds=180), metadata={"memory_percent": 96.0}, source="psutil")]) == []


def test_process_rule_requires_explicit_indicator_and_exact_match() -> None:
    engine = fixed_engine()
    ordinary = make_event(EventType.PROCESS_START, index=1, process_name="unknown-app.exe", username=None, source_ip=None, source="psutil")
    assert engine.evaluate([ordinary]) == []

    process_rule = fixed_engine(
        registry=RuleRegistry((
            ProcessIndicatorRule(
                ProcessIndicatorConfig(enabled=True, process_names=("known-tool.exe",))
            ),
        ))
    )
    configured = make_event(EventType.PROCESS_START, index=2, process_name="KNOWN-TOOL.EXE", username=None, source_ip=None, source="psutil")
    result = process_rule.evaluate([configured])
    assert len(result) == 1
    assert result[0].rule_id == "PROCESS_INDICATOR"
    assert result[0].severity == Severity.LOW
    assert result[0].evidence["matched_field"] == "process_name"
    assert "unfamiliar name or path by itself is not a match" in result[0].explanation


def test_process_rule_matches_only_explicit_path_prefix() -> None:
    engine = fixed_engine(
        registry=RuleRegistry((ProcessIndicatorRule(
            ProcessIndicatorConfig(enabled=True, executable_path_prefixes=("C:/Tools/Review/",))
        ),))
    )
    match_event = make_event(
        EventType.PROCESS_START, index=1, process_name="tool.exe", username=None, source_ip=None,
        source="psutil", metadata={"executable_path": "c:\\tools\\review\\tool.exe"},
    )
    other = make_event(
        EventType.PROCESS_START, index=2, process_name="tool.exe", username=None, source_ip=None,
        source="psutil", metadata={"executable_path": "c:\\other\\tool.exe"},
    )
    assert len(engine.evaluate([match_event])) == 1
    assert engine.evaluate([other]) == []


def test_config_file_is_editable_and_invalid_values_are_rejected(project_scratch: Path) -> None:
    from detection.rules import (
        FailedLoginBurstConfig,
        LoginTimingConfig,
        MultipleAccountsConfig,
        ProcessIndicatorConfig,
        ResourceAnomalyConfig,
        load_rule_configuration,
        build_default_registry,
    )

    default_path = Path(__file__).resolve().parents[1] / "config" / "detection_rules.json"
    config = load_rule_configuration(default_path)
    assert len(build_default_registry(config).rules) == 5
    assert config["rules"]["AUTH_FAILED_BURST"]["threshold"] == 5

    config["rules"]["AUTH_FAILED_BURST"]["threshold"] = 7
    alternate = project_scratch / "rules.json"
    alternate.write_text(json.dumps(config), encoding="utf-8")
    changed = DetectionEngine.from_config_file(str(alternate))
    assert changed.registry.get("AUTH_FAILED_BURST").config.threshold == 7

    with pytest.raises(ValueError):
        FailedLoginBurstConfig(threshold=0)
    with pytest.raises(ValueError):
        FailedLoginBurstConfig(window_seconds=0)
    with pytest.raises(ValueError):
        MultipleAccountsConfig(minimum_attempts=2, minimum_unique_usernames=3)
    with pytest.raises(ValueError):
        LoginTimingConfig(expected_start="8 am")
    with pytest.raises(ValueError):
        ResourceAnomalyConfig(minimum_samples=1, sustained_seconds=10)
    with pytest.raises(ValueError):
        ProcessIndicatorConfig(enabled=True)
    config["version"] = 1.0
    with pytest.raises(ValueError):
        build_default_registry(config)


def test_duplicate_input_event_and_batch_replay_do_not_duplicate_detection() -> None:
    events = burst_events(5)
    engine = fixed_engine()
    results = engine.evaluate([*events, events[-1]])
    assert len(results) == 1
    assert engine.evaluate(events) == []


def test_engine_handles_large_generator_input_without_history_rescans() -> None:
    engine = fixed_engine()
    def generated():
        for index in range(5000):
            yield make_event(
                index=index,
                at=START + timedelta(seconds=index),
                username=f"unique-{index}",
                source_ip=None,
            )
    assert engine.evaluate(generated()) == []
    assert engine.events_processed == 5000


def test_result_serialization_and_severity_are_separate_from_evidence_strength() -> None:
    result = fixed_engine().evaluate(burst_events(5))[0]
    payload = result.to_dict()
    assert payload["severity"] == "MEDIUM"
    assert payload["evidence_strength"] == "MEDIUM"
    assert payload["source_type"] == "REAL"
    assert payload["detected_at"] == "2026-01-01T01:00:00.000000Z"
    assert "recommended_action" in payload
    json.dumps(payload)
    assert assess_severity("AUTH_FAILED_BURST", {"event_count": 10, "threshold": 5}) == Severity.HIGH
    assert Severity.CRITICAL.value == "CRITICAL"


def test_invalid_engine_inputs_are_rejected() -> None:
    engine = fixed_engine()
    with pytest.raises(TypeError):
        engine.evaluate([object()])
    with pytest.raises(ValueError):
        DetectionEngine(max_seen_event_ids=0)
