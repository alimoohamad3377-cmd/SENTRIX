"""Mocked tests for safe, optional, read-only collectors."""

from __future__ import annotations

from datetime import datetime, timezone
import threading
import time
from types import SimpleNamespace

import pytest

from collectors.base_collector import BaseCollector, CollectorStatus
from collectors.system_collector import (
    SystemProcessCollector,
    SystemResourceCollector,
)
from collectors.windows_event_collector import (
    WindowsEventCollector,
    parse_windows_security_event_xml,
)
from core.event_schema import EventType, SourceType
from services.monitoring_service import CollectorManager


def _xml(
    event_id: int = 4625,
    *,
    fields: str = '<Data Name="TargetUserName">student</Data><Data Name="LogonType">3</Data><Data Name="IpAddress">203.0.113.8</Data>',
    record_id: int = 18,
) -> str:
    return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><EventID>{event_id}</EventID>
      <TimeCreated SystemTime="2026-01-02T03:04:05.1234567Z"/>
      <EventRecordID>{record_id}</EventRecordID><Computer>LAB-PC</Computer></System>
      <EventData>{fields}<Data Name="Password">must not be collected</Data></EventData>
    </Event>"""


class FakeEventApi:
    EvtQueryChannelPath = 1
    EvtQueryReverseDirection = 2
    EvtRenderEventXml = 1

    def __init__(self, payloads: tuple[str, ...] = ()) -> None:
        self.payloads = payloads
        self.closed: list[object] = []
        self.queries: list[tuple[object, ...]] = []

    def EvtQuery(self, *args: object) -> str:
        self.queries.append(args)
        return "query-handle"

    def EvtNext(self, query: object, count: int, timeout: int) -> tuple[str, ...]:
        return self.payloads[:count]

    def EvtRender(self, handle: str, flag: int) -> str:
        return handle

    def EvtClose(self, handle: object) -> None:
        self.closed.append(handle)


class FakeWinError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(code, message)
        self.winerror = code


def test_parses_failed_login_as_real_and_only_keeps_allowlisted_fields() -> None:
    event = parse_windows_security_event_xml(_xml())

    assert event is not None
    assert event.event_type == EventType.LOGIN_FAILURE
    assert event.source_type == SourceType.REAL
    assert event.username == "student"
    assert event.source_ip == "203.0.113.8"
    assert event.hostname == "LAB-PC"
    assert event.metadata["windows_event_id"] == 4625
    assert event.metadata["logon_type"] == 3
    assert "Password" not in event.metadata
    assert event.timestamp == datetime(2026, 1, 2, 3, 4, 5, 123456, tzinfo=timezone.utc)


def test_parses_successful_login_and_optional_missing_fields() -> None:
    successful = parse_windows_security_event_xml(_xml(4624))
    missing = parse_windows_security_event_xml(
        _xml(4625, fields="", record_id=19)
    )

    assert successful is not None and successful.event_type == EventType.LOGIN_SUCCESS
    assert successful.status == "SUCCESS"
    assert missing is not None
    assert missing.username is None
    assert missing.source_ip is None
    assert "logon_type" not in missing.metadata


def test_invalid_or_unrelated_windows_records_are_skipped() -> None:
    assert parse_windows_security_event_xml(_xml(4688)) is None
    assert parse_windows_security_event_xml("<Event>bad") is None
    assert parse_windows_security_event_xml(
        _xml(4624).replace('SystemTime="2026-01-02T03:04:05.1234567Z"', "")
    ) is None


def test_windows_collector_deduplicates_and_closes_read_handles() -> None:
    api = FakeEventApi((_xml(4624, record_id=22), _xml(4625, record_id=23)))
    collector = WindowsEventCollector(event_api=api, platform_name="win32")

    events = collector.collect()
    repeated = collector.collect()

    assert [event.event_type for event in events] == [
        EventType.LOGIN_FAILURE,
        EventType.LOGIN_SUCCESS,
    ]
    assert repeated == ()
    assert all(event.source_type == SourceType.REAL for event in events)
    assert api.queries[0][0] == "Security"
    assert "4624" in api.queries[0][2]
    assert "Password" not in str([event.metadata for event in events])
    assert "query-handle" in api.closed


def test_security_log_permission_denied_is_reported_without_raising() -> None:
    class DeniedApi(FakeEventApi):
        def EvtQuery(self, *args: object) -> str:
            raise FakeWinError(5, "Access is denied")

    collector = WindowsEventCollector(
        event_api=DeniedApi(), platform_name="win32"
    )

    assert collector.collect() == ()
    health = collector.get_status()
    assert health.status == CollectorStatus.PERMISSION_DENIED
    assert "permission to read" in health.message
    assert health.last_error_type == "FakeWinError"


def test_windows_collector_handles_missing_package_and_unsupported_platform(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import collectors.windows_event_collector as windows_module

    def no_pywin32(name: str) -> object:
        raise ImportError(name)

    monkeypatch.setattr(windows_module.importlib, "import_module", no_pywin32)
    missing = WindowsEventCollector(platform_name="win32")
    unsupported = WindowsEventCollector(platform_name="linux", event_api=FakeEventApi())

    assert missing.start() is False
    assert missing.get_status().status == CollectorStatus.UNSUPPORTED
    assert unsupported.collect() == ()
    assert unsupported.get_status().status == CollectorStatus.UNSUPPORTED


def test_missing_psutil_marks_both_system_collectors_unsupported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import collectors.system_collector as system_module

    def no_psutil(name: str) -> object:
        raise ImportError(name)

    monkeypatch.setattr(system_module.importlib, "import_module", no_psutil)
    processes = SystemProcessCollector()
    resources = SystemResourceCollector()

    assert processes.start() is False
    assert resources.start() is False
    assert processes.get_status().status == CollectorStatus.UNSUPPORTED
    assert resources.get_status().status == CollectorStatus.UNSUPPORTED


class FakePsutil:
    class AccessDenied(Exception):
        pass

    class NoSuchProcess(Exception):
        pass

    class ZombieProcess(Exception):
        pass

    def __init__(self, records: tuple[object, ...] = ()) -> None:
        self.records = records
        self.cpu = 12.5
        self.memory = SimpleNamespace(percent=42.0, available=123456)

    def process_iter(self, attrs: list[str]) -> tuple[object, ...]:
        return self.records

    def cpu_percent(self, interval: None = None) -> float:
        return self.cpu

    def virtual_memory(self) -> SimpleNamespace:
        return self.memory


class FakeProcess:
    def __init__(self, **info: object) -> None:
        self.info = info
        self.pid = info.get("pid")


class UnavailableProcess:
    def __init__(self, error: type[Exception], pid: int) -> None:
        self.error = error
        self.pid = pid

    @property
    def info(self) -> dict[str, object]:
        raise self.error()


def test_process_collector_captures_metadata_and_detects_disappearance() -> None:
    fake = FakePsutil(
        (FakeProcess(
            pid=401,
            name="editor.exe",
            username="student",
            create_time=1700000000.0,
            cpu_percent=1.25,
            memory_percent=2.5,
            exe="C:\\Users\\student\\editor.exe",
        ),)
    )
    collector = SystemProcessCollector(system=fake)

    started = collector.collect()
    fake.records = ()
    stopped = collector.collect()

    assert len(started) == len(stopped) == 1
    assert started[0].event_type == EventType.PROCESS_START
    assert started[0].source_type == SourceType.REAL
    assert started[0].process_id == 401
    assert started[0].process_name == "editor.exe"
    assert started[0].username == "student"
    assert started[0].metadata["cpu_percent"] == 1.25
    assert started[0].metadata["memory_percent"] == 2.5
    assert "creation_time_utc" in started[0].metadata
    assert "executable_path" not in started[0].metadata
    assert stopped[0].event_type == EventType.PROCESS_STOP
    assert stopped[0].process_id == 401


def test_concurrent_process_collection_does_not_duplicate_first_seen_events() -> None:
    collector = SystemProcessCollector(
        system=FakePsutil(
            (FakeProcess(pid=410, name="parallel.exe", create_time=1700000000.0),)
        )
    )
    barrier = threading.Barrier(5)
    batches: list[tuple[object, ...]] = []

    def collect_after_barrier() -> None:
        barrier.wait()
        batches.append(collector.collect())

    workers = [
        threading.Thread(target=collect_after_barrier)
        for _ in range(4)
    ]
    for worker in workers:
        worker.start()
    barrier.wait()
    for worker in workers:
        worker.join(timeout=2)

    all_events = [event for batch in batches for event in batch]
    assert all(not worker.is_alive() for worker in workers)
    assert len(all_events) == 1
    assert all_events[0].event_type == EventType.PROCESS_START


def test_process_collector_handles_per_process_access_denied_and_optional_path() -> None:
    fake = FakePsutil(
        (
            UnavailableProcess(FakePsutil.AccessDenied, 999),
            UnavailableProcess(FakePsutil.NoSuchProcess, 998),
            UnavailableProcess(FakePsutil.ZombieProcess, 997),
            FakeProcess(
                pid=402,
                name="viewer.exe",
                username=None,
                create_time=None,
                cpu_percent=None,
                memory_percent=4.0,
                exe="C:\\Program Files\\viewer.exe",
            ),
        )
    )
    collector = SystemProcessCollector(
        system=fake, include_executable_path=True
    )

    events = collector.collect()

    assert len(events) == 1
    assert events[0].process_id == 402
    assert events[0].username is None
    assert events[0].metadata["executable_path"] == "C:\\Program Files\\viewer.exe"


def test_resource_collector_emits_real_bounded_anomaly_observation() -> None:
    fake = FakePsutil()
    fake.cpu = 96.0
    fake.memory = SimpleNamespace(percent=45.0, available=456789)
    collector = SystemResourceCollector(system=fake, interval_seconds=1)

    events = collector.collect()

    assert len(events) == 1
    assert events[0].event_type == EventType.RESOURCE_UPDATE
    assert events[0].source_type == SourceType.REAL
    assert events[0].status == "ANOMALY"
    assert events[0].metadata["cpu_percent"] == 96.0
    assert events[0].metadata["available_memory_bytes"] == 456789
    assert "not a confirmed attack" in events[0].description
    assert collector.collect() == ()


def test_resource_collector_keeps_supported_fields_when_cpu_is_unsupported() -> None:
    class PartialPsutil(FakePsutil):
        def cpu_percent(self, interval: None = None) -> float:
            raise NotImplementedError

    collector = SystemResourceCollector(system=PartialPsutil())
    event = collector.collect()[0]

    assert "cpu_percent" not in event.metadata
    assert event.metadata["memory_percent"] == 42.0
    assert event.metadata["available_memory_bytes"] == 123456
    assert event.source_type == SourceType.REAL


def test_invalid_collector_parameters_are_rejected() -> None:
    with pytest.raises(ValueError):
        WindowsEventCollector(batch_size=0, event_api=FakeEventApi(), platform_name="win32")
    with pytest.raises(ValueError):
        SystemProcessCollector(max_processes=0, system=FakePsutil())
    with pytest.raises(ValueError):
        SystemResourceCollector(interval_seconds=0.5, system=FakePsutil())
    with pytest.raises(ValueError):
        SystemResourceCollector(cpu_anomaly_threshold=101, system=FakePsutil())


class OneEventCollector(BaseCollector):
    def __init__(self) -> None:
        super().__init__("one-event", interval_seconds=1)
        self.delivered = threading.Event()

    def _collect(self):
        if self.delivered.is_set():
            return ()
        self.delivered.set()
        event = parse_windows_security_event_xml(_xml(4624, record_id=100))
        return (event,) if event is not None else ()


def test_start_duplicate_prevention_safe_shutdown_and_manager_delivery() -> None:
    collector = OneEventCollector()
    received = []
    delivered = threading.Event()

    def handle(event: object) -> None:
        received.append(event)
        delivered.set()

    class FailedStartCollector(BaseCollector):
        def __init__(self) -> None:
            super().__init__("failed-start")

        def start(self) -> bool:
            raise RuntimeError("startup failure")

        def _collect(self):
            return ()

    manager = CollectorManager(
        [FailedStartCollector(), collector],
        event_handler=handle,
        queue_limit=2,
    )

    manager.start()
    assert delivered.wait(2)
    manager.start()

    assert collector.get_status().running is True
    assert len(manager.drain_events()) == 1
    assert len(received) == 1
    status_by_name = {item["name"]: item for item in manager.get_status()}
    assert status_by_name["failed-start"]["status"] == CollectorStatus.ERROR.value
    assert status_by_name["one-event"]["status"] == CollectorStatus.AVAILABLE.value
    manager.stop(timeout_seconds=1)
    assert collector.get_status().running is False
    assert collector.get_status().status == CollectorStatus.STOPPED


def test_concurrent_start_calls_create_only_one_worker() -> None:
    collector = OneEventCollector()
    barrier = threading.Barrier(3)
    results: list[bool] = []

    def start_after_barrier() -> None:
        barrier.wait()
        results.append(collector.start())

    workers = [threading.Thread(target=start_after_barrier) for _ in range(2)]
    for worker in workers:
        worker.start()
    barrier.wait()
    for worker in workers:
        worker.join(timeout=2)

    assert sorted(results) == [False, True]
    assert collector.get_status().running is True
    assert collector.stop(timeout_seconds=1) is True


def test_process_and_resource_events_keep_real_provenance() -> None:
    process_collector = SystemProcessCollector(
        system=FakePsutil((FakeProcess(pid=11, name="x", create_time=1700000000.0),))
    )
    resource_collector = SystemResourceCollector(system=FakePsutil())

    events = (*process_collector.collect(), *resource_collector.collect())

    assert events
    assert all(event.source_type == SourceType.REAL for event in events)
    assert all(event.source != "simulation" for event in events)
