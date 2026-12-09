"""Safe, deterministic local simulation and lifecycle controls.

The simulator creates only in-memory NormalizedEvent objects. It never attempts
authentication, launches processes, reads host state, or executes commands.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import StrEnum
import logging
import math
import random
import threading
from typing import TYPE_CHECKING
from uuid import NAMESPACE_URL, uuid4, uuid5

from collectors.base_collector import BaseCollector, CollectorHealth, CollectorStatus
from core.event_schema import (
    EventCategory,
    EventSource,
    EventStatus,
    EventType,
    NormalizedEvent,
    SourceType,
    parse_timestamp,
)
from core.exceptions import (
    EventValidationError,
    SimulationInputError,
    SimulatorShutdownError,
    SimulatorStateError,
)

if TYPE_CHECKING:
    from config.settings import Settings

logger = logging.getLogger("os_sentinel.simulation")

SIMULATION_NOTICE = "Synthetic educational event; not collected from this host."
SIMULATED_HOSTNAME = "simulated-host"
FIXED_SAMPLE_START = datetime(2025, 1, 1, 12, 0, tzinfo=timezone.utc)
REPEATED_FAILURE_SOURCE_IP = "198.51.100.27"
MULTI_ACCOUNT_SOURCE_IP = "203.0.113.44"
NORMAL_SOURCE_IP = "192.0.2.25"


class Scenario(StrEnum):
    NORMAL_ACTIVITY = "normal_activity"
    REPEATED_FAILED_LOGINS = "repeated_failed_logins"
    MULTIPLE_ACCOUNT_ATTEMPTS = "multiple_account_attempts"
    MIXED_ACTIVITY = "mixed_activity"
    RESOURCE_ANOMALY = "resource_anomaly"


_SCENARIO_ALIASES = {
    "a": Scenario.NORMAL_ACTIVITY,
    "scenario_a": Scenario.NORMAL_ACTIVITY,
    "b": Scenario.REPEATED_FAILED_LOGINS,
    "scenario_b": Scenario.REPEATED_FAILED_LOGINS,
    "c": Scenario.MULTIPLE_ACCOUNT_ATTEMPTS,
    "scenario_c": Scenario.MULTIPLE_ACCOUNT_ATTEMPTS,
    "multiple_accounts": Scenario.MULTIPLE_ACCOUNT_ATTEMPTS,
    "scenario_multiple_accounts": Scenario.MULTIPLE_ACCOUNT_ATTEMPTS,
    "d": Scenario.MIXED_ACTIVITY,
    "scenario_d": Scenario.MIXED_ACTIVITY,
    "e": Scenario.RESOURCE_ANOMALY,
    "scenario_e": Scenario.RESOURCE_ANOMALY,
}
_MIN_EVENT_INTERVAL_SECONDS = 0.02
_MAX_EVENT_INTERVAL_SECONDS = 3600.0


def normalize_scenario(value: Scenario | str) -> Scenario:
    """Accept a Scenario enum, its value, or a concise A-E selector."""
    if isinstance(value, Scenario):
        return value
    if not isinstance(value, str):
        raise SimulationInputError("scenario must be one of the supported scenarios.")
    normalized = value.strip().casefold().replace("-", "_").replace(" ", "_")
    if normalized in _SCENARIO_ALIASES:
        return _SCENARIO_ALIASES[normalized]
    try:
        return Scenario(normalized)
    except ValueError as exc:
        choices = ", ".join(item.value for item in Scenario)
        raise SimulationInputError(f"Unknown scenario. Choose one of: {choices}.") from exc


def _validate_interval(value: float) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or not _MIN_EVENT_INTERVAL_SECONDS <= value <= _MAX_EVENT_INTERVAL_SECONDS
    ):
        raise SimulationInputError(
            f"event interval must be between {_MIN_EVENT_INTERVAL_SECONDS} "
            f"and {_MAX_EVENT_INTERVAL_SECONDS} seconds."
        )
    return float(value)


def _validate_start_time(value: datetime | str | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    try:
        return parse_timestamp(value)
    except EventValidationError as exc:
        raise SimulationInputError(
            "simulation start time must be a timezone-aware ISO-8601 timestamp."
        ) from exc


@dataclass(frozen=True, slots=True)
class SimulationConfig:
    """Validated simulation timing and scenario parameters."""

    event_interval_seconds: float = 1.0
    failed_login_count: int = 5
    failed_login_window_seconds: int = 600
    account_count: int = 5
    history_limit: int = 2000
    random_seed: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "event_interval_seconds", _validate_interval(self.event_interval_seconds)
        )
        for field_name in (
            "failed_login_count",
            "failed_login_window_seconds",
            "account_count",
            "history_limit",
        ):
            value = getattr(self, field_name)
            limits = {
                "failed_login_count": (2, 10000),
                "failed_login_window_seconds": (1, 86400),
                "account_count": (2, 1000),
                "history_limit": (1, 100000),
            }
            minimum, maximum = limits[field_name]
            if isinstance(value, bool) or not isinstance(value, int) or value < minimum or value > maximum:
                raise SimulationInputError(
                    f"{field_name} must be an integer between {minimum} and {maximum}."
                )
        if self.random_seed is not None and (
            isinstance(self.random_seed, bool) or not isinstance(self.random_seed, int)
        ):
            raise SimulationInputError("random_seed must be an integer or None.")

    @classmethod
    def from_settings(
        cls, settings: Settings, *, random_seed: int | None = None
    ) -> SimulationConfig:
        """Build simulator defaults from the central application configuration."""
        return cls(
            event_interval_seconds=max(
                _MIN_EVENT_INTERVAL_SECONDS, float(settings.refresh_interval_seconds)
            ),
            failed_login_count=max(2, settings.failed_login_threshold),
            failed_login_window_seconds=settings.failed_login_window_minutes * 60,
            random_seed=random_seed,
        )


class SimulationCollector(BaseCollector):
    """Generate local, explicitly labeled simulation events and control a worker."""

    def __init__(
        self,
        config: SimulationConfig | None = None,
        *,
        on_event: Callable[[NormalizedEvent], None] | None = None,
    ) -> None:
        self.config = config or SimulationConfig()
        self.name = "simulation"
        self._on_event = on_event
        self._condition = threading.Condition(threading.RLock())
        self._rng = random.Random(self.config.random_seed)
        self._scenario = Scenario.NORMAL_ACTIVITY
        self._event_interval_seconds = self.config.event_interval_seconds
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._paused = False
        self._history: deque[NormalizedEvent] = deque(
            maxlen=self.config.history_limit
        )
        self._pending: deque[NormalizedEvent] = deque(
            maxlen=self.config.history_limit
        )
        self._live_batch: deque[NormalizedEvent] = deque()
        self._manual_batches: dict[Scenario, deque[NormalizedEvent]] = {}
        self._dropped_pending_count = 0
        self._total_events_generated = 0
        self._last_event_at: str | None = None

    def set_event_handler(
        self, handler: Callable[[NormalizedEvent], None] | None
    ) -> None:
        """Allow CollectorManager to route simulation events into its pipeline."""
        if handler is not None and not callable(handler):
            raise TypeError("event handler must be callable or None.")
        with self._condition:
            self._on_event = handler

    def get_status(self) -> CollectorHealth:
        """Return a health snapshot compatible with real collector status."""
        with self._condition:
            running = self._running and self._thread is not None and self._thread.is_alive()
            if running and self._paused:
                message = "Simulation is paused."
            elif running:
                message = "Simulation is running."
            else:
                message = "Simulation is stopped."
            return CollectorHealth(
                name="simulation",
                status=CollectorStatus.AVAILABLE,
                message=message,
                running=running,
                last_collected_at=self._last_event_at,
                events_collected=self._total_events_generated,
            )

    @property
    def selected_scenario(self) -> Scenario:
        with self._condition:
            return self._scenario

    @property
    def event_interval_seconds(self) -> float:
        with self._condition:
            return self._event_interval_seconds

    @property
    def generation_speed(self) -> float:
        """Events per second; this is the inverse of the configured interval."""
        with self._condition:
            return 1.0 / self._event_interval_seconds

    @property
    def is_running(self) -> bool:
        with self._condition:
            return self._running

    @property
    def is_paused(self) -> bool:
        with self._condition:
            return self._paused

    @property
    def worker_thread_alive(self) -> bool:
        with self._condition:
            return self._thread is not None and self._thread.is_alive()

    @property
    def history(self) -> tuple[NormalizedEvent, ...]:
        with self._condition:
            return tuple(self._history)

    @property
    def dropped_pending_count(self) -> int:
        with self._condition:
            return self._dropped_pending_count

    def collect(self) -> Iterable[NormalizedEvent]:
        """Drain events emitted since the previous collect call."""
        with self._condition:
            collected = tuple(self._pending)
            self._pending.clear()
            return collected

    def configure_failed_login_pattern(
        self, *, failed_login_count: int, failed_login_window_seconds: int
    ) -> SimulationConfig:
        """Align synthetic failures with the active detection threshold and window."""
        updated = replace(
            self.config,
            failed_login_count=failed_login_count,
            failed_login_window_seconds=failed_login_window_seconds,
        )
        with self._condition:
            if self._running or (self._thread is not None and self._thread.is_alive()):
                raise SimulatorStateError(
                    "Failed-login simulation settings can change only while stopped."
                )
            self.config = updated
            self._manual_batches.pop(Scenario.REPEATED_FAILED_LOGINS, None)
            self._manual_batches.pop(Scenario.MULTIPLE_ACCOUNT_ATTEMPTS, None)
        return updated

    def select_scenario(self, scenario: Scenario | str) -> Scenario:
        """Select a scenario. If running, the next event comes from the new one."""
        selected = normalize_scenario(scenario)
        with self._condition:
            self._scenario = selected
            self._live_batch.clear()
            self._manual_batches.pop(selected, None)
            self._condition.notify_all()
        return selected

    def set_event_interval(self, interval_seconds: float) -> float:
        """Set time between background events; bounded to a safe, practical range."""
        interval = _validate_interval(interval_seconds)
        with self._condition:
            self._event_interval_seconds = interval
            self._condition.notify_all()
        return interval

    def set_generation_speed(self, events_per_second: float) -> float:
        """Set bounded generation speed in events per second."""
        if (
            isinstance(events_per_second, bool)
            or not isinstance(events_per_second, (int, float))
            or not math.isfinite(events_per_second)
            or events_per_second <= 0
        ):
            raise SimulationInputError("generation speed must be a positive number.")
        return self.set_event_interval(1.0 / float(events_per_second))

    def generate_scenario(
        self,
        scenario: Scenario | str,
        *,
        start_time: datetime | str | None = None,
        seed: int | None = None,
    ) -> tuple[NormalizedEvent, ...]:
        """Generate one complete scenario dataset without starting a worker."""
        selected = normalize_scenario(scenario)
        start = _validate_start_time(start_time)
        effective_seed = self.config.random_seed if seed is None else seed
        if effective_seed is not None and (
            isinstance(effective_seed, bool) or not isinstance(effective_seed, int)
        ):
            raise SimulationInputError("seed must be an integer or None.")
        rng = random.Random(effective_seed)
        index = 0

        marker = self._make_event(
            selected,
            index,
            EventType.SIMULATION_MARKER,
            start,
            "Simulation marker: this scenario contains synthetic educational events.",
            seed=effective_seed,
            status=EventStatus.INFO,
            metadata={"activity_kind": "scenario_marker"},
        )
        index += 1
        events: list[NormalizedEvent] = [marker]

        if selected == Scenario.NORMAL_ACTIVITY:
            events.extend(self._normal_activity(selected, start, rng, effective_seed, index))
        elif selected == Scenario.REPEATED_FAILED_LOGINS:
            events.extend(
                self._failed_login_events(
                    selected, start, rng, effective_seed, index,
                    count=self.config.failed_login_count,
                    source_ip=REPEATED_FAILURE_SOURCE_IP,
                    same_username=True,
                )
            )
        elif selected == Scenario.MULTIPLE_ACCOUNT_ATTEMPTS:
            events.extend(
                self._failed_login_events(
                    selected, start, rng, effective_seed, index,
                    count=self.config.account_count,
                    source_ip=MULTI_ACCOUNT_SOURCE_IP,
                    same_username=False,
                )
            )
        elif selected == Scenario.MIXED_ACTIVITY:
            events.extend(
                self._normal_activity(
                    selected, start, rng, effective_seed, index, include_warning=False
                )
            )
            index += 8
            events.extend(
                self._failed_login_events(
                    selected, start, rng, effective_seed, index,
                    count=self.config.failed_login_count,
                    source_ip=REPEATED_FAILURE_SOURCE_IP,
                    same_username=True,
                )
            )
        elif selected == Scenario.RESOURCE_ANOMALY:
            events.extend(
                self._resource_anomaly(selected, start, rng, effective_seed, index)
            )

        return tuple(sorted(events, key=lambda event: (event.timestamp, event.event_id)))

    def generate_sample_dataset(
        self,
        *,
        seed: int = 42,
        start_time: datetime | str = FIXED_SAMPLE_START,
    ) -> tuple[NormalizedEvent, ...]:
        """Return a reproducible fixture dataset for an aware start time and seed."""
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise SimulationInputError("seed must be an integer.")
        start = _validate_start_time(start_time)
        dataset: list[NormalizedEvent] = []
        for scenario_index, scenario in enumerate(Scenario):
            dataset.extend(
                self.generate_scenario(
                    scenario, start_time=start, seed=seed + scenario_index
                )
            )
        return tuple(sorted(dataset, key=lambda event: (event.timestamp, event.event_id)))

    def generate_single_event(
        self,
        scenario: Scenario | str | None = None,
        *,
        start_time: datetime | str | None = None,
    ) -> NormalizedEvent:
        """Generate exactly one event from the selected scenario and record it."""
        with self._condition:
            selected = self._scenario if scenario is None else normalize_scenario(scenario)
            batch = self._manual_batches.get(selected)
            if not batch:
                batch = deque(
                    self.generate_scenario(
                        selected, start_time=start_time, seed=self._next_seed_locked()
                    )
                )
                # The single-event control promises one activity record. A marker
                # describes a complete batch and must not consume the user's click.
                while batch and batch[0].event_type == EventType.SIMULATION_MARKER:
                    batch.popleft()
                self._manual_batches[selected] = batch
            if not batch:
                raise SimulationInputError(
                    "The selected scenario did not contain an activity event."
                )
            event = batch.popleft()
            callback = self._record_locked(event)
        self._deliver_callback(event, callback)
        return event

    def start(
        self,
        scenario: Scenario | str | None = None,
        *,
        interval_seconds: float | None = None,
    ) -> None:
        """Start one non-daemon worker. Duplicate starts are rejected."""
        with self._condition:
            if self._thread is not None and self._thread.is_alive():
                raise SimulatorStateError("The simulation worker is already running.")
            if self._thread is not None:
                self._thread = None
            if scenario is not None:
                self._scenario = normalize_scenario(scenario)
            if interval_seconds is not None:
                self._event_interval_seconds = _validate_interval(interval_seconds)
            self._stop_event = threading.Event()
            self._paused = False
            self._running = True
            self._live_batch = deque(
                self.generate_scenario(
                    self._scenario,
                    start_time=datetime.now(timezone.utc),
                    seed=self._next_seed_locked(),
                )
            )
            worker = threading.Thread(
                target=self._run,
                name=f"OSSentinelSimulation-{uuid4().hex[:8]}",
                daemon=False,
            )
            self._thread = worker
            try:
                worker.start()
            except RuntimeError:
                self._running = False
                self._thread = None
                raise

    def stop(self, *, timeout_seconds: float = 5.0) -> None:
        """Signal and join the worker; raise if safe shutdown exceeds the timeout."""
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds < 0
        ):
            raise SimulationInputError("shutdown timeout must be a non-negative number.")
        with self._condition:
            worker = self._thread
            if worker is None:
                self._running = False
                self._paused = False
                return
            self._stop_event.set()
            self._condition.notify_all()

        if worker is threading.current_thread():
            return
        worker.join(timeout=float(timeout_seconds))
        if worker.is_alive():
            raise SimulatorShutdownError(
                "The simulation worker did not stop before the timeout."
            )
        with self._condition:
            if self._thread is worker:
                self._thread = None
            self._running = False
            self._paused = False
            self._condition.notify_all()

    def pause(self) -> None:
        """Pause after any event currently being delivered completes."""
        with self._condition:
            if not self._running:
                raise SimulatorStateError("Cannot pause a simulation that is not running.")
            self._paused = True
            self._condition.notify_all()

    def resume(self) -> None:
        """Resume a paused worker."""
        with self._condition:
            if not self._running or not self._paused:
                raise SimulatorStateError("Only a paused simulation can be resumed.")
            self._paused = False
            self._condition.notify_all()

    def reset_state(self, *, stop_timeout_seconds: float = 5.0) -> None:
        """Stop safely and clear generated records and control state."""
        self.stop(timeout_seconds=stop_timeout_seconds)
        with self._condition:
            self._scenario = Scenario.NORMAL_ACTIVITY
            self._event_interval_seconds = self.config.event_interval_seconds
            self._history.clear()
            self._pending.clear()
            self._live_batch.clear()
            self._manual_batches.clear()
            self._dropped_pending_count = 0
            self._total_events_generated = 0
            self._last_event_at = None
            self._rng = random.Random(self.config.random_seed)
            self._paused = False
            self._running = False

    def _next_seed_locked(self) -> int:
        return self._rng.getrandbits(63)

    def _run(self) -> None:
        try:
            while True:
                with self._condition:
                    while self._paused and not self._stop_event.is_set():
                        self._condition.wait()
                    if self._stop_event.is_set():
                        break

                    self._condition.wait_for(
                        lambda: self._stop_event.is_set() or self._paused,
                        timeout=self._event_interval_seconds,
                    )
                    if self._stop_event.is_set():
                        break
                    if self._paused:
                        continue
                    if not self._live_batch:
                        self._live_batch = deque(
                            self.generate_scenario(
                                self._scenario,
                                start_time=datetime.now(timezone.utc),
                                seed=self._next_seed_locked(),
                            )
                        )
                    event = self._live_batch.popleft()
                self._publish(event)
        except Exception:
            logger.exception("Simulation worker stopped after an internal error.")
        finally:
            with self._condition:
                self._running = False
                self._paused = False
                self._condition.notify_all()

    def _record_locked(
        self, event: NormalizedEvent
    ) -> Callable[[NormalizedEvent], None] | None:
        """Record one event while the condition lock is held."""
        if len(self._pending) == self._pending.maxlen:
            self._dropped_pending_count += 1
        self._history.append(event)
        self._pending.append(event)
        self._total_events_generated += 1
        self._last_event_at = event.timestamp.isoformat()
        return self._on_event

    def _deliver_callback(
        self,
        event: NormalizedEvent,
        callback: Callable[[NormalizedEvent], None] | None,
    ) -> None:
        """Invoke callbacks outside the state lock to avoid reentrant deadlocks."""
        if callback is None:
            return
        try:
            callback(event)
        except Exception:
            logger.exception("Simulation event callback failed.")

    def _publish(self, event: NormalizedEvent) -> None:
        with self._condition:
            callback = self._record_locked(event)
        self._deliver_callback(event, callback)

    def _event_identifier(
        self, scenario: Scenario, seed: int | None, start_time: datetime, index: int
    ) -> str | None:
        if seed is None:
            return None
        name = (
            f"os-sentinel:{scenario.value}:{seed}:"
            f"{start_time.isoformat()}:{index}"
        )
        return str(uuid5(NAMESPACE_URL, name))

    def _make_event(
        self,
        scenario: Scenario,
        index: int,
        event_type: EventType,
        start_time: datetime,
        description: str,
        *,
        seed: int | None,
        offset_seconds: float = 0,
        username: str | None = None,
        source_ip: str | None = None,
        process_name: str | None = None,
        process_id: int | None = None,
        status: EventStatus | str | None = None,
        metadata: dict[str, object] | None = None,
    ) -> NormalizedEvent:
        event_metadata: dict[str, object] = {
            "scenario": scenario.value,
            "simulation": True,
            "notice": SIMULATION_NOTICE,
        }
        if metadata:
            event_metadata.update(metadata)
        identifier = self._event_identifier(scenario, seed, start_time, index)
        kwargs: dict[str, object] = {}
        if identifier is not None:
            kwargs["event_id"] = identifier
        category_by_type = {
            EventType.LOGIN_SUCCESS: EventCategory.AUTHENTICATION,
            EventType.LOGIN_FAILURE: EventCategory.AUTHENTICATION,
            EventType.LOGOUT: EventCategory.AUTHENTICATION,
            EventType.PROCESS_START: EventCategory.PROCESS,
            EventType.PROCESS_STOP: EventCategory.PROCESS,
            EventType.RESOURCE_UPDATE: EventCategory.RESOURCE,
            EventType.SYSTEM_WARNING: EventCategory.SYSTEM,
            EventType.SIMULATION_MARKER: EventCategory.SIMULATION,
        }
        return NormalizedEvent(
            **kwargs,  # type: ignore[arg-type]
            event_type=event_type,
            category=category_by_type[event_type],
            source=EventSource.SIMULATOR,
            source_type=SourceType.SIMULATED,
            timestamp=start_time + timedelta(seconds=offset_seconds),
            hostname=SIMULATED_HOSTNAME,
            username=username,
            source_ip=source_ip,
            process_name=process_name,
            process_id=process_id,
            status=status,
            description=description,
            metadata=event_metadata,
        )

    def _normal_activity(
        self,
        scenario: Scenario,
        start_time: datetime,
        rng: random.Random,
        seed: int | None,
        first_index: int,
        *,
        include_warning: bool = True,
    ) -> list[NormalizedEvent]:
        process_id = rng.randint(2000, 60000)
        process_name = rng.choice(
            ("browser.exe", "text_editor.exe", "document_viewer.exe")
        )
        cpu_first = round(rng.uniform(12.0, 45.0), 1)
        memory_first = round(rng.uniform(35.0, 72.0), 1)
        cpu_second = round(rng.uniform(10.0, 48.0), 1)
        memory_second = round(rng.uniform(35.0, 75.0), 1)
        events = [
            self._make_event(
                scenario, first_index, EventType.LOGIN_SUCCESS, start_time,
                "Simulated successful sign-in during ordinary activity.",
                seed=seed, offset_seconds=-95, username="sim_user_01",
                source_ip=NORMAL_SOURCE_IP, status=EventStatus.SUCCESS,
                metadata={"activity_kind": "normal"},
            ),
            self._make_event(
                scenario, first_index + 1, EventType.PROCESS_START, start_time,
                "Simulated ordinary process start; no process was launched.",
                seed=seed, offset_seconds=-80, username="sim_user_01",
                process_name=process_name, process_id=process_id,
                status=EventStatus.STARTED, metadata={"activity_kind": "normal"},
            ),
            self._make_event(
                scenario, first_index + 2, EventType.RESOURCE_UPDATE, start_time,
                "Simulated normal CPU and memory observation.",
                seed=seed, offset_seconds=-60, status=EventStatus.INFO,
                metadata={
                    "activity_kind": "normal",
                    "cpu_percent": cpu_first,
                    "memory_percent": memory_first,
                    "sample_interval_seconds": 1,
                },
            ),
            self._make_event(
                scenario, first_index + 3, EventType.LOGIN_SUCCESS, start_time,
                "Simulated successful sign-in during ordinary activity.",
                seed=seed, offset_seconds=-40, username="sim_user_02",
                source_ip=NORMAL_SOURCE_IP, status=EventStatus.SUCCESS,
                metadata={"activity_kind": "normal"},
            ),
            self._make_event(
                scenario, first_index + 4, EventType.LOGOUT, start_time,
                "Simulated ordinary user logout.",
                seed=seed, offset_seconds=-30, username="sim_user_01",
                source_ip=NORMAL_SOURCE_IP, status=EventStatus.SUCCESS,
                metadata={"activity_kind": "normal"},
            ),
            self._make_event(
                scenario, first_index + 5, EventType.PROCESS_STOP, start_time,
                "Simulated ordinary process stop; no process was terminated.",
                seed=seed, offset_seconds=-15, username="sim_user_01",
                process_name=process_name, process_id=process_id,
                status=EventStatus.STOPPED, metadata={"activity_kind": "normal"},
            ),
            self._make_event(
                scenario, first_index + 6, EventType.RESOURCE_UPDATE, start_time,
                "Simulated normal CPU and memory observation.",
                seed=seed, offset_seconds=-8, status=EventStatus.INFO,
                metadata={
                    "activity_kind": "normal",
                    "cpu_percent": cpu_second,
                    "memory_percent": memory_second,
                    "sample_interval_seconds": 1,
                },
            ),
        ]
        if include_warning:
            events.append(
                self._make_event(
                    scenario, first_index + 7, EventType.SYSTEM_WARNING, start_time,
                    "Simulated informational warning about an optional feed.",
                    seed=seed, offset_seconds=-3, status=EventStatus.WARNING,
                    metadata={
                        "activity_kind": "informational",
                        "warning_code": "OPTIONAL_FEED_UNAVAILABLE",
                    },
                )
            )
        return events

    def _failed_login_events(
        self,
        scenario: Scenario,
        start_time: datetime,
        rng: random.Random,
        seed: int | None,
        first_index: int,
        *,
        count: int,
        source_ip: str,
        same_username: bool,
    ) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        window = self.config.failed_login_window_seconds
        usernames = (
            ["sim_user_target"] * count
            if same_username
            else [f"sim_user_{index + 1:02d}" for index in range(count)]
        )
        positions = list(range(count))
        rng.shuffle(positions)
        for attempt in range(count):
            offset = -window + window * (attempt + 1) / (count + 1)
            assessment = (
                "suspicious_pattern_not_proof_of_password_spraying"
                if not same_username
                else "repeated_failures_for_review_not_proof_of_attack"
            )
            events.append(
                self._make_event(
                    scenario,
                    first_index + attempt,
                    EventType.LOGIN_FAILURE,
                    start_time,
                    (
                        "Simulated failed sign-in in a repeated-failure pattern; "
                        "this is educational data, not a real login attempt."
                        if same_username
                        else
                        "Simulated failed sign-in across account references; "
                        "a suspicious pattern, not proof of password spraying."
                    ),
                    seed=seed,
                    offset_seconds=offset,
                    username=usernames[positions[attempt]],
                    source_ip=source_ip,
                    status=EventStatus.FAILURE,
                    metadata={
                        "activity_kind": "suspicious_pattern",
                        "attempt_number": attempt + 1,
                        "assessment": assessment,
                    },
                )
            )
        return events

    def _resource_anomaly(
        self,
        scenario: Scenario,
        start_time: datetime,
        rng: random.Random,
        seed: int | None,
        first_index: int,
    ) -> list[NormalizedEvent]:
        readings = (
            (rng.uniform(94.0, 98.0), rng.uniform(65.0, 82.0)),
            (rng.uniform(95.0, 99.0), rng.uniform(88.0, 94.0)),
            (rng.uniform(91.0, 97.0), rng.uniform(92.0, 98.0)),
        )
        events: list[NormalizedEvent] = []
        for index, (cpu, memory) in enumerate(readings):
            events.append(
                self._make_event(
                    scenario,
                    first_index + index,
                    EventType.RESOURCE_UPDATE,
                    start_time,
                    "Simulated high resource reading; an anomaly for review, not a confirmed attack.",
                    seed=seed,
                    offset_seconds=(-90, -45, -3)[index],
                    status=EventStatus.ANOMALY,
                    metadata={
                        "activity_kind": "resource_anomaly",
                        "cpu_percent": round(cpu, 1),
                        "memory_percent": round(memory, 1),
                        "sample_interval_seconds": 45,
                        "assessment": "resource_anomaly_not_confirmed_attack",
                    },
                )
            )
        return events


SimulationEngine = SimulationCollector



