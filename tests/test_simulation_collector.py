"""Safe scenario generation and simulator control tests."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import time

import pytest

from collectors.simulation_collector import (
    MULTI_ACCOUNT_SOURCE_IP,
    REPEATED_FAILURE_SOURCE_IP,
    Scenario,
    SimulationCollector,
    SimulationConfig,
    normalize_scenario,
)
from core.event_schema import EventType, SourceType
from core.exceptions import SimulationInputError, SimulatorStateError

START = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def make_simulator(**overrides: object) -> SimulationCollector:
    values: dict[str, object] = {
        "event_interval_seconds": 0.02,
        "failed_login_count": 5,
        "failed_login_window_seconds": 300,
        "account_count": 4,
        "history_limit": 1000,
        "random_seed": 1234,
    }
    values.update(overrides)
    return SimulationCollector(SimulationConfig(**values))  # type: ignore[arg-type]


def wait_until(predicate, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


@pytest.mark.parametrize("scenario", list(Scenario))
def test_every_scenario_emits_only_labeled_simulated_events(scenario: Scenario) -> None:
    events = make_simulator().generate_scenario(scenario, start_time=START, seed=77)
    assert events
    assert all(event.source_type == SourceType.SIMULATED for event in events)
    assert all(event.source == "simulation" for event in events)
    assert all(event.metadata["simulation"] is True for event in events)
    assert all(event.metadata["scenario"] == scenario.value for event in events)
    assert any(event.event_type == EventType.SIMULATION_MARKER for event in events)


def test_normal_activity_contains_ordinary_host_activity() -> None:
    events = make_simulator().generate_scenario(Scenario.NORMAL_ACTIVITY, start_time=START, seed=5)
    types = {event.event_type for event in events}
    assert EventType.LOGIN_SUCCESS in types
    assert EventType.LOGOUT in types
    assert EventType.PROCESS_START in types
    assert EventType.PROCESS_STOP in types
    assert EventType.RESOURCE_UPDATE in types
    assert any(event.metadata.get("activity_kind") == "normal" for event in events)


def test_repeated_failures_share_account_and_source_within_window() -> None:
    config = SimulationConfig(
        failed_login_count=6, failed_login_window_seconds=180, random_seed=4
    )
    events = SimulationCollector(config).generate_scenario(
        Scenario.REPEATED_FAILED_LOGINS, start_time=START, seed=4
    )
    failures = [event for event in events if event.event_type == EventType.LOGIN_FAILURE]
    assert len(failures) == 6
    assert {event.username for event in failures} == {"sim_user_target"}
    assert {event.source_ip for event in failures} == {REPEATED_FAILURE_SOURCE_IP}
    assert max(event.timestamp for event in failures) - min(
        event.timestamp for event in failures
    ) <= timedelta(seconds=config.failed_login_window_seconds)


def test_multiple_account_pattern_is_cautious_and_uses_one_source() -> None:
    events = make_simulator().generate_scenario(
        Scenario.MULTIPLE_ACCOUNT_ATTEMPTS, start_time=START, seed=8
    )
    failures = [event for event in events if event.event_type == EventType.LOGIN_FAILURE]
    assert len({event.username for event in failures}) == 4
    assert {event.source_ip for event in failures} == {MULTI_ACCOUNT_SOURCE_IP}
    assert all("not proof of password spraying" in event.description.lower() for event in failures)
    assert all(
        event.metadata["assessment"]
        == "suspicious_pattern_not_proof_of_password_spraying"
        for event in failures
    )


def test_mixed_activity_includes_normal_and_suspicious_records() -> None:
    events = make_simulator().generate_scenario(
        Scenario.MIXED_ACTIVITY, start_time=START, seed=22
    )
    kinds = {event.metadata.get("activity_kind") for event in events}
    assert "normal" in kinds
    assert "suspicious_pattern" in kinds
    assert EventType.LOGIN_SUCCESS in {event.event_type for event in events}
    assert EventType.LOGIN_FAILURE in {event.event_type for event in events}


def test_resource_anomaly_is_not_described_as_a_confirmed_attack() -> None:
    events = make_simulator().generate_scenario(
        Scenario.RESOURCE_ANOMALY, start_time=START, seed=9
    )
    readings = [event for event in events if event.event_type == EventType.RESOURCE_UPDATE]
    assert readings
    assert any(
        event.metadata["cpu_percent"] >= 90 or event.metadata["memory_percent"] >= 90
        for event in readings
    )
    assert all(event.status == "ANOMALY" for event in readings)
    assert all("not a confirmed attack" in event.description for event in readings)


def test_fixed_dataset_is_reproducible_and_has_unique_ids() -> None:
    simulator = make_simulator()
    first = simulator.generate_sample_dataset(seed=101, start_time=START)
    second = simulator.generate_sample_dataset(seed=101, start_time=START)
    assert [event.to_json() for event in first] == [event.to_json() for event in second]
    assert len({event.event_id for event in first}) == len(first)


def test_generate_single_event_records_and_collect_drains_it() -> None:
    simulator = make_simulator()
    event = simulator.generate_single_event(Scenario.NORMAL_ACTIVITY, start_time=START)
    assert len(simulator.history) == 1
    assert tuple(simulator.collect()) == (event,)
    assert tuple(simulator.collect()) == ()


def test_start_rejects_duplicate_worker_and_stop_joins_it() -> None:
    simulator = make_simulator()
    simulator.start(Scenario.NORMAL_ACTIVITY)
    assert simulator.is_running
    assert simulator.worker_thread_alive
    with pytest.raises(SimulatorStateError, match="already running"):
        simulator.start()
    assert wait_until(lambda: len(simulator.history) >= 1)
    simulator.stop(timeout_seconds=2)
    assert not simulator.is_running
    assert not simulator.worker_thread_alive


def test_pause_resume_and_reset_controls() -> None:
    simulator = make_simulator()
    simulator.start(Scenario.NORMAL_ACTIVITY)
    assert wait_until(lambda: len(simulator.history) >= 1)
    simulator.pause()
    assert simulator.is_paused
    time.sleep(0.07)
    paused_count = len(simulator.history)
    time.sleep(0.07)
    assert len(simulator.history) == paused_count
    simulator.resume()
    assert not simulator.is_paused
    assert wait_until(lambda: len(simulator.history) > paused_count)
    simulator.reset_state(stop_timeout_seconds=2)
    assert not simulator.is_running
    assert not simulator.worker_thread_alive
    assert simulator.history == ()
    assert simulator.selected_scenario == Scenario.NORMAL_ACTIVITY


def test_concurrent_single_event_generation_is_thread_safe() -> None:
    simulator = make_simulator()
    with ThreadPoolExecutor(max_workers=8) as pool:
        events = list(
            pool.map(
                lambda _: simulator.generate_single_event(
                    Scenario.NORMAL_ACTIVITY, start_time=START
                ),
                range(80),
            )
        )
    assert len(events) == 80
    assert len({event.event_id for event in events}) == 80
    assert len(simulator.history) == 80


def test_invalid_scenario_config_and_control_values_are_rejected() -> None:
    with pytest.raises(SimulationInputError, match="Unknown scenario"):
        normalize_scenario("unrecognized")
    with pytest.raises(SimulationInputError, match="event interval"):
        SimulationConfig(event_interval_seconds=0)
    with pytest.raises(SimulationInputError, match="account_count"):
        SimulationConfig(account_count=1)
    simulator = make_simulator()
    with pytest.raises(SimulationInputError, match="positive number"):
        simulator.set_generation_speed(0)
    with pytest.raises(SimulationInputError, match="timezone-aware"):
        simulator.generate_scenario(Scenario.NORMAL_ACTIVITY, start_time="2026-01-01T12:00:00")
    with pytest.raises(SimulatorStateError, match="not running"):
        simulator.pause()


def test_scenario_selection_generation_speed_and_bounded_history() -> None:
    simulator = make_simulator(history_limit=3)
    assert simulator.select_scenario("C") == Scenario.MULTIPLE_ACCOUNT_ATTEMPTS
    assert simulator.set_generation_speed(2.0) == 0.5
    for _ in range(5):
        simulator.generate_single_event(start_time=START)
    assert len(simulator.history) == 3
    assert simulator.dropped_pending_count == 2
    assert len(tuple(simulator.collect())) == 3
