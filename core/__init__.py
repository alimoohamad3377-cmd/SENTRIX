"""Core event contracts and expected application errors."""

from .event_schema import (
    SCHEMA_VERSION,
    EventCategory,
    EventSource,
    EventStatus,
    EventType,
    NormalizedEvent,
    SourceType,
    format_timestamp,
    parse_timestamp,
)
from .exceptions import (
    CollectorUnavailableError,
    ConfigurationError,
    DatabaseError,
    EventValidationError,
    OSentinelError,
    SimulationInputError,
    SimulatorShutdownError,
    SimulatorStateError,
)

__all__ = [
    "SCHEMA_VERSION",
    "CollectorUnavailableError",
    "ConfigurationError",
    "DatabaseError",
    "EventCategory",
    "EventSource",
    "EventStatus",
    "EventType",
    "EventValidationError",
    "NormalizedEvent",
    "OSentinelError",
    "SimulationInputError",
    "SimulatorShutdownError",
    "SimulatorStateError",
    "SourceType",
    "format_timestamp",
    "parse_timestamp",
]



