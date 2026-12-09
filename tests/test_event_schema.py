"""Validation, provenance, and serialization tests for normalized events."""
from datetime import datetime, timezone
import pytest
from core.event_schema import SCHEMA_VERSION, EventCategory, EventSource, EventStatus, EventType, NormalizedEvent, SourceType
from core.exceptions import EventValidationError

def make_event(**overrides: object) -> NormalizedEvent:
    values: dict[str, object] = {
        "event_type": EventType.LOGIN_SUCCESS,
        "category": EventCategory.AUTHENTICATION,
        "source": "windows_security_log",
        "source_type": SourceType.REAL,
        "timestamp": datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc),
        "description": "A successful sign-in event.",
    }
    values.update(overrides)
    return NormalizedEvent(**values)  # type: ignore[arg-type]

def test_event_generates_unique_ids_and_uses_current_schema() -> None:
    first = make_event()
    second = make_event()
    assert first.event_id != second.event_id
    assert first.schema_version == SCHEMA_VERSION

def test_timestamp_is_timezone_aware_and_normalized_to_utc() -> None:
    event = make_event(timestamp="2026-01-01T15:00:00+03:00")
    assert event.timestamp == datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    assert event.to_dict()["timestamp"] == "2026-01-01T12:00:00.000000Z"
    assert NormalizedEvent.from_json(event.to_json()).to_dict() == event.to_dict()

def test_naive_or_invalid_timestamps_are_rejected() -> None:
    with pytest.raises(EventValidationError, match="timezone"):
        make_event(timestamp=datetime(2026, 1, 1, 12, 0))
    with pytest.raises(EventValidationError, match="ISO-8601"):
        make_event(timestamp="not-a-time")

def test_missing_real_optional_facts_remain_none() -> None:
    event = make_event(hostname=None, username=None, source_ip=None, process_name=None)
    serialized = event.to_dict()
    assert serialized["hostname"] is None
    assert serialized["username"] is None
    assert serialized["source_ip"] is None
    assert serialized["process_name"] is None

def test_simulated_and_real_provenance_are_explicit() -> None:
    simulated = make_event(
        event_type=EventType.SIMULATION_MARKER,
        category=EventCategory.SIMULATION,
        source=EventSource.SIMULATOR,
        source_type=SourceType.SIMULATED,
        description="A synthetic simulation marker.",
    )
    assert simulated.to_dict()["source_type"] == "SIMULATED"
    assert simulated.source_mode == "simulated"
    with pytest.raises(EventValidationError, match="must be labeled SIMULATED"):
        make_event(source="simulation", source_type=SourceType.REAL)
    with pytest.raises(EventValidationError, match="must be SIMULATED"):
        make_event(event_type=EventType.SIMULATION_MARKER, category=EventCategory.SIMULATION)

def test_event_type_category_mismatch_and_missing_required_fields_fail() -> None:
    with pytest.raises(EventValidationError, match="must use category"):
        make_event(category=EventCategory.PROCESS)
    with pytest.raises(EventValidationError, match="missing required fields"):
        NormalizedEvent.from_dict({"event_type": "LOGIN_SUCCESS"})

def test_optional_ip_process_id_and_secret_metadata_are_validated() -> None:
    with pytest.raises(EventValidationError, match="valid IP"):
        make_event(source_ip="not-an-ip")
    with pytest.raises(EventValidationError, match="positive integer"):
        make_event(process_id=0)
    with pytest.raises(EventValidationError, match="authentication secrets"):
        make_event(metadata={"access_token": "do-not-store"})
    with pytest.raises(EventValidationError, match="authentication secrets"):
        make_event(description="token=example-secret-value")

def test_all_required_event_types_are_available() -> None:
    assert {item.name for item in EventType} == {
        "LOGIN_SUCCESS", "LOGIN_FAILURE", "LOGOUT", "PROCESS_START",
        "PROCESS_STOP", "RESOURCE_UPDATE", "SYSTEM_WARNING", "SIMULATION_MARKER"
    }
    assert EventStatus.ANOMALY.value == "ANOMALY"


def test_schema_version_requires_an_integer() -> None:
    with pytest.raises(EventValidationError, match="schema_version"):
        make_event(schema_version=2.0)


def test_sensitive_assignment_is_rejected_in_optional_text_fields() -> None:
    with pytest.raises(EventValidationError, match="authentication secrets"):
        make_event(username="token=example-secret-value")
    with pytest.raises(EventValidationError, match="authentication secrets"):
        make_event(source="collector token=example-secret-value")


def test_nested_metadata_is_immutable_after_event_creation() -> None:
    event = make_event(metadata={"sample": {"values": [1, 2]}})
    with pytest.raises(TypeError):
        event.metadata["sample"]["new"] = "value"  # type: ignore[index]
    with pytest.raises(TypeError):
        event.metadata["sample"]["values"][0] = 9  # type: ignore[index]
