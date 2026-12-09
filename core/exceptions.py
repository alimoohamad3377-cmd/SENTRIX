"""Application-specific exception types."""


class OSentinelError(Exception):
    """Base class for expected application errors."""


class ConfigurationError(OSentinelError, ValueError):
    """Raised when configuration is invalid or escapes the project root."""


class DatabaseError(OSentinelError):
    """Raised for database initialization or access failures."""


class CollectorUnavailableError(OSentinelError):
    """Raised when an optional collector cannot be used on this host."""


class EventValidationError(OSentinelError, ValueError):
    """Raised when an event violates the normalized event contract."""


class SimulationInputError(OSentinelError, ValueError):
    """Raised for invalid simulator configuration or scenario input."""


class SimulatorStateError(OSentinelError, RuntimeError):
    """Raised when a simulator control is invalid for its current state."""


class SimulatorShutdownError(SimulatorStateError):
    """Raised when the simulator worker does not stop within its timeout."""

