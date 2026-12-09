"""GUI-independent service orchestration for the OS Sentinel desktop app."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import logging
import json
import queue
import threading
import time

from alerts.alert_manager import Alert, AlertManager
from collectors.base_collector import BaseCollector
from collectors.simulation_collector import SimulationCollector, SimulationConfig
from collectors.system_collector import SystemProcessCollector, SystemResourceCollector
from collectors.windows_event_collector import WindowsEventCollector
from config.settings import Settings
from core.event_schema import NormalizedEvent
from database.db_manager import DatabaseManager
from database.repositories import EventRepository
from detection.models import DetectionResult
from services.dashboard_service import DashboardService
from services.analytics_service import AnalyticsService
from services.detection_config_service import DetectionConfigService
from services.event_processing_service import EventProcessingService
from services.monitoring_service import MonitoringService
from services.settings_service import DashboardSettings, SettingsService
from services.system_snapshot_service import SystemSnapshot, SystemSnapshotService

logger = logging.getLogger("os_sentinel.gui_controller")
_LIVE_QUEUE_LIMIT = 10_000
_SHUTDOWN_WARNING_SECONDS = 15.0


@dataclass(frozen=True, slots=True)
class ControllerMessage:
    text: str
    is_error: bool = False


class DashboardController:
    """Connect GUI actions to monitoring, simulation, detection, and persistence."""

    def __init__(
        self,
        settings: Settings,
        *,
        collectors: Sequence[BaseCollector] | None = None,
        system_snapshot_service: SystemSnapshotService | None = None,
    ) -> None:
        self.base_settings = settings
        self.database = DatabaseManager(settings.database_path)
        self.database.initialize()
        self.pipeline = EventProcessingService(self.database)
        self.dashboard = DashboardService(self.database)
        self.analytics_service = AnalyticsService(self.database)
        self.events = EventRepository(self.database)
        self.alerts: AlertManager = self.pipeline.alerts
        self.detection_config = DetectionConfigService(
            self.database,
            self.pipeline.engine,
            configuration_path=settings.project_root / "config" / "detection_rules.json",
            settings=settings,
        )
        self.settings = SettingsService(
            self.database, settings, self.detection_config
        )
        self._settings_state = self.settings.load()
        self._custom_collectors = collectors
        self._monitoring_event_handler: Callable[[NormalizedEvent], None] = self._on_real_event
        self.monitoring = self._build_monitoring_service()
        self.simulation = SimulationCollector(
            SimulationConfig.from_settings(settings),
            on_event=self._on_simulated_event,
        )
        self._sync_simulation_detection_config()
        self.system_snapshot_service = system_snapshot_service or SystemSnapshotService()
        self._snapshot: SystemSnapshot | None = None
        self._snapshot_lock = threading.RLock()
        self._snapshot_collecting = False
        self._live_queue: queue.Queue[NormalizedEvent] = queue.Queue(maxsize=_LIVE_QUEUE_LIMIT)
        self._message_queue: queue.Queue[ControllerMessage] = queue.Queue(maxsize=500)
        self._dropped_live_count = 0
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._background_threads: set[threading.Thread] = set()
        self._real_starting = False
        self._real_stopping = False
        self._simulation_starting = False
        self._simulation_stopping = False
        self._shutdown_requested = False
        self._shutdown_complete = False
        self._shutdown_error: str | None = None
        self._shutdown_thread: threading.Thread | None = None
        self._pending_monitoring_interval: int | None = None

    def overview(self, *, hours: int = 24) -> dict[str, object]:
        return self.dashboard.overview(hours=hours)

    def analytics(self, **filters: object) -> dict[str, object]:
        return self.analytics_service.calculate(**filters)  # type: ignore[arg-type]

    def list_events(
        self,
        *,
        source_type: str | None = None,
        event_type: str | None = None,
        search: str | None = None,
        start: object = None,
        end: object = None,
        limit: int = 200,
        offset: int = 0,
        order: str = "desc",
    ) -> tuple[dict[str, object], ...]:
        return self.events.list_events(
            source_type=source_type,
            event_type=event_type,
            search=search,
            start=start,  # type: ignore[arg-type]
            end=end,  # type: ignore[arg-type]
            limit=limit,
            offset=offset,
            order=order,
        )

    def list_alerts(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        search: str | None = None,
        source_type: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> tuple[Alert, ...]:
        return self.alerts.list_alerts(
            severity=severity, status=status, search=search, source_type=source_type,
            limit=limit, offset=offset
        )

    def list_alert_rows(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        search: str | None = None,
        source_type: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> tuple[dict[str, object], ...]:
        """Join alert rows to their matched rule name and originating sources."""
        alerts = self.list_alerts(
            severity=severity, status=status, search=search, source_type=source_type,
            limit=limit, offset=offset
        )
        result_ids = tuple(alert.detection_id for alert in alerts)
        details: dict[str, tuple[str, tuple[str, ...]]] = {}
        if result_ids:
            placeholders = ",".join("?" for _ in result_ids)
            with self.database.connection() as connection:
                rows = connection.execute(
                    "SELECT result_id, rule_name, source_names_json FROM detection_results "
                    f"WHERE result_id IN ({placeholders})",
                    result_ids,
                ).fetchall()
            for row in rows:
                raw_sources = json.loads(str(row["source_names_json"]))
                sources = (
                    tuple(
                        str(value) for value in raw_sources
                        if isinstance(value, str) and value.strip()
                    )
                    if isinstance(raw_sources, list)
                    else ()
                )
                details[str(row["result_id"])] = (str(row["rule_name"]), sources)
        output = []
        for alert in alerts:
            rule_name, sources = details.get(alert.detection_id, (alert.rule_id, ()))
            output.append(
                alert.to_dict()
                | {
                    "rule_name": rule_name,
                    "related_source": ", ".join(sources) if sources else alert.source_type.value,
                }
            )
        return tuple(output)

    def alert_details(self, alert_id: str) -> dict[str, object]:
        alert = self.alerts.get_alert(alert_id)
        detection = self.dashboard.detections.get(alert.detection_id)
        related = tuple(
            event
            for event_id in alert.related_event_ids
            if (event := self.events.get(event_id)) is not None
        )
        return {
            "alert": alert,
            "detection": detection,
            "events": related,
            "audit": self.alerts.list_audit_records(alert_id),
        }

    def list_detections(self, *, limit: int = 500) -> tuple[dict[str, object], ...]:
        return self.dashboard.list_detections(limit=limit)

    def list_rules(self) -> tuple[dict[str, object], ...]:
        return self.detection_config.list_rules()

    def update_rule(
        self, rule_id: str, *, enabled: bool, parameters: dict[str, object]
    ) -> dict[str, object]:
        return self.detection_config.update_rule(
            rule_id, enabled=enabled, parameters=parameters
        )

    def get_settings(self) -> DashboardSettings:
        self._settings_state = self.settings.load()
        return self._settings_state

    def save_settings(self, **values: object) -> DashboardSettings:
        previous_interval = self._settings_state.monitoring_interval_seconds
        updated = self.settings.save(**values)  # type: ignore[arg-type]
        self._settings_state = updated
        if updated.monitoring_interval_seconds != previous_interval:
            if self.real_monitoring_active or self._real_starting:
                self._pending_monitoring_interval = updated.monitoring_interval_seconds
            else:
                self._rebuild_monitoring_service()
        return updated

    def acknowledge_alert(self, alert_id: str) -> Alert:
        return self.alerts.acknowledge(alert_id)

    def resolve_alert(self, alert_id: str, note: str | None = None) -> Alert:
        return self.alerts.resolve(alert_id, note)

    def acknowledge_alert_async(self, alert_id: str) -> None:
        self._background_action(
            lambda: self.alerts.acknowledge(alert_id),
            success="Alert acknowledged and audit history updated.",
        )

    def resolve_alert_async(self, alert_id: str, note: str | None = None) -> None:
        self._background_action(
            lambda: self.alerts.resolve(alert_id, note),
            success="Alert resolved and audit history updated.",
        )

    def collectors_status(self) -> tuple[dict[str, object], ...]:
        real = list(self.monitoring.get_collector_statuses())
        sim = self.simulation.get_status().to_dict()
        return tuple(real + [sim])

    @property
    def real_monitoring_active(self) -> bool:
        return any(
            bool(status.get("running")) for status in self.monitoring.get_collector_statuses()
        )

    @property
    def simulation_active(self) -> bool:
        return self.simulation.is_running

    @property
    def current_mode(self) -> str:
        real = self.real_monitoring_active
        simulated = self.simulation_active
        if real and simulated:
            return "REAL + SIMULATED"
        if real:
            return "REAL MONITORING"
        if simulated:
            return "SIMULATION MODE"
        return f"IDLE • DEFAULT {self._settings_state.default_source_mode}"

    @property
    def dropped_live_count(self) -> int:
        with self._lock:
            return self._dropped_live_count

    @property
    def shutdown_complete(self) -> bool:
        """True only after every controller-owned background worker has exited."""
        with self._lock:
            return self._shutdown_complete

    @property
    def shutdown_error(self) -> str | None:
        """A non-fatal shutdown warning while the controller keeps retrying stops."""
        with self._lock:
            return self._shutdown_error

    @property
    def background_worker_names(self) -> tuple[str, ...]:
        """Names of active helper and collection workers, for diagnostics/tests."""
        with self._lock:
            names = [thread.name for thread in self._background_threads if thread.is_alive()]
        names.extend(
            f"collector:{collector.name}"
            for collector in self.monitoring.manager.collectors
            if bool(getattr(collector, "worker_thread_alive", False))
        )
        if self.simulation.worker_thread_alive:
            names.append("simulation")
        return tuple(sorted(set(names)))

    def drain_live_events(self, *, limit: int = 500) -> tuple[NormalizedEvent, ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer.")
        output = []
        for _ in range(limit):
            try:
                output.append(self._live_queue.get_nowait())
            except queue.Empty:
                break
        return tuple(output)

    def drain_messages(self, *, limit: int = 100) -> tuple[ControllerMessage, ...]:
        output = []
        for _ in range(limit):
            try:
                output.append(self._message_queue.get_nowait())
            except queue.Empty:
                break
        return tuple(output)

    def event_by_id(self, event_id: str) -> dict[str, object] | None:
        return self.events.get(event_id)

    def system_snapshot(self) -> SystemSnapshot | None:
        with self._snapshot_lock:
            return self._snapshot

    @property
    def system_snapshot_collecting(self) -> bool:
        with self._snapshot_lock:
            return self._snapshot_collecting

    def collect_system_snapshot(self) -> bool:
        """Collect one user-requested read-only snapshot off the Tk thread."""
        with self._snapshot_lock:
            if self._snapshot_collecting or self._shutdown_requested:
                return False
            self._snapshot_collecting = True

        def collect() -> None:
            try:
                snapshot = self.system_snapshot_service.collect()
                with self._snapshot_lock:
                    self._snapshot = snapshot
            except Exception as exc:
                logger.exception("Explicit system snapshot collection failed.")
                self._report_error(f"System snapshot could not be collected: {type(exc).__name__}.")
            finally:
                with self._snapshot_lock:
                    self._snapshot_collecting = False

        if not self._spawn_background(collect, "OSSentinelSystemSnapshot"):
            with self._snapshot_lock:
                self._snapshot_collecting = False
            return False
        return True

    def start_monitoring(self) -> bool:
        with self._lock:
            if self._shutdown_requested or self.real_monitoring_active or self._real_starting:
                return False
            self._real_starting = True

        def start() -> None:
            try:
                self.monitoring.start()
            except Exception as exc:
                logger.warning("Real monitoring could not start (%s).", type(exc).__name__)
            finally:
                with self._condition:
                    self._real_starting = False
                    self._condition.notify_all()

        if not self._spawn_background(start, "OSSentinelMonitoringStart"):
            with self._condition:
                self._real_starting = False
                self._condition.notify_all()
            return False
        return True

    def stop_monitoring(self) -> bool:
        with self._lock:
            if self._real_stopping or self._shutdown_requested:
                return False
            if not self.real_monitoring_active and not self._real_starting:
                return False
            self._real_stopping = True

        def stop() -> None:
            try:
                with self._condition:
                    while self._real_starting:
                        self._condition.wait()
                stopped = self.monitoring.stop(timeout_seconds=3.0)
                if not stopped:
                    self._report_error("One or more real collectors are still stopping.")
                elif self._pending_monitoring_interval is not None:
                    self._rebuild_monitoring_service()
                    self._pending_monitoring_interval = None
            except Exception as exc:
                logger.warning("Real monitoring did not stop cleanly (%s).", type(exc).__name__)
            finally:
                with self._condition:
                    self._real_stopping = False
                    self._condition.notify_all()

        if not self._spawn_background(stop, "OSSentinelMonitoringStop"):
            with self._condition:
                self._real_stopping = False
                self._condition.notify_all()
            return False
        return True

    def _sync_simulation_detection_config(self) -> None:
        self.simulation.configure_failed_login_pattern(
            failed_login_count=self._settings_state.failed_login_threshold,
            failed_login_window_seconds=self._settings_state.failed_login_window_seconds,
        )

    def start_simulation(self, scenario: str, interval_seconds: float) -> bool:
        with self._lock:
            if self._shutdown_requested or self.simulation_active or self._simulation_starting:
                return False
            self._simulation_starting = True

        def start() -> None:
            try:
                self._sync_simulation_detection_config()
                self.simulation.start(scenario, interval_seconds=interval_seconds)
            except Exception as exc:
                self._report_error(f"Simulation could not start: {exc}")
            finally:
                with self._condition:
                    self._simulation_starting = False
                    self._condition.notify_all()

        if not self._spawn_background(start, "OSSentinelSimulationStart"):
            with self._condition:
                self._simulation_starting = False
                self._condition.notify_all()
            return False
        return True

    def stop_simulation(self) -> bool:
        with self._lock:
            if self._simulation_stopping or self._shutdown_requested:
                return False
            if not self.simulation_active and not self._simulation_starting:
                return False
            self._simulation_stopping = True

        def stop() -> None:
            try:
                with self._condition:
                    while self._simulation_starting:
                        self._condition.wait()
                self.simulation.stop(timeout_seconds=3.0)
                self._report_message("Simulation worker stopped safely.")
            except Exception as exc:
                self._report_error(f"Simulation did not stop cleanly: {exc}")
            finally:
                with self._condition:
                    self._simulation_stopping = False
                    self._condition.notify_all()

        if not self._spawn_background(stop, "OSSentinelSimulationStop"):
            with self._condition:
                self._simulation_stopping = False
                self._condition.notify_all()
            return False
        return True

    def pause_simulation(self) -> None:
        self.simulation.pause()

    def resume_simulation(self) -> None:
        self.simulation.resume()

    def generate_single_simulated_event(self, scenario: str | None = None) -> bool:
        def generate() -> None:
            try:
                if scenario is not None:
                    self.simulation.select_scenario(scenario)
                if not self.simulation.is_running:
                    self._sync_simulation_detection_config()
                event = self.simulation.generate_single_event()
                persisted = self.events.get(event.event_id) is not None
                if not persisted:
                    self._report_error(
                        "A single simulated event was generated but could not be confirmed in event history."
                    )
                    return
                self._report_message(
                    f"Saved one {event.event_type.value} event as SIMULATED."
                )
            except Exception as exc:
                self._report_error(f"A sample event could not be generated: {exc}")

        return self._spawn_background(generate, "OSSentinelSimulationSingle")

    def reset_simulation(self) -> bool:
        def reset() -> None:
            try:
                self.simulation.reset_state(stop_timeout_seconds=3.0)
                self._report_message(
                    "Simulator state reset. Persisted events and alerts were retained."
                )
            except Exception as exc:
                self._report_error(f"Simulator state could not be reset: {exc}")

        return self._spawn_background(reset, "OSSentinelSimulationReset")

    def apply_retention(self) -> None:
        def prune() -> None:
            try:
                result = self.settings.apply_retention_now()
                self._report_message(
                    f"Retention applied: {result.events_deleted} events, "
                    f"{result.detections_deleted} detections, {result.alerts_deleted} alerts removed."
                )
            except Exception as exc:
                self._report_error(f"Retention could not be applied: {exc}")

        self._spawn_background(prune, "OSSentinelRetention")

    def start_export(
        self,
        export_kind: str,
        *,
        filters: Mapping[str, object] | None = None,
        alert_id: str | None = None,
    ) -> None:
        selected_filters = dict(filters or {})

        def export() -> None:
            try:
                from services.report_service import ReportService

                reports = ReportService(self.database, self.base_settings.export_directory)
                event_filters = {key: selected_filters.get(key) for key in ("start", "end", "event_type", "source_type")}
                alert_filters = {key: selected_filters.get(key) for key in ("start", "end", "severity", "status", "source_type")}
                detection_filters = {key: selected_filters.get(key) for key in ("start", "end", "severity", "source_type")}
                if export_kind == "events_csv":
                    path = reports.export_events_csv(**event_filters)  # type: ignore[arg-type]
                elif export_kind == "events_json":
                    path = reports.export_events_json(**event_filters)  # type: ignore[arg-type]
                elif export_kind == "alerts_csv":
                    path = reports.export_alerts_csv(**alert_filters)  # type: ignore[arg-type]
                elif export_kind == "alerts_json":
                    path = reports.export_alerts_json(**alert_filters)  # type: ignore[arg-type]
                elif export_kind == "detections_json":
                    path = reports.export_detections_json(**detection_filters)  # type: ignore[arg-type]
                elif export_kind == "security_summary_json":
                    path = reports.export_security_summary_json(**selected_filters)  # type: ignore[arg-type]
                elif export_kind == "security_summary_pdf":
                    path = reports.export_security_summary_pdf(**selected_filters)  # type: ignore[arg-type]
                elif export_kind == "incident_json" and alert_id:
                    path = reports.export_incident_detail_json(alert_id)
                elif export_kind == "incident_pdf" and alert_id:
                    path = reports.export_incident_detail_pdf(alert_id)
                else:
                    raise ValueError("Choose an available export format.")
                self._report_message(f"Export created: {path.name}")
            except Exception as exc:
                self._report_error(f"Export could not be created: {exc}")

        self._spawn_background(export, "OSSentinelExport")

    def shutdown(self) -> None:
        """Stop owned workers asynchronously and never report a false completion."""
        with self._condition:
            if self._shutdown_complete:
                return
            self._shutdown_requested = True
            if self._shutdown_thread is not None and self._shutdown_thread.is_alive():
                return
            self._shutdown_error = None
            worker = threading.Thread(
                target=self._shutdown_workers,
                name="OSSentinelShutdown",
                daemon=True,
            )
            self._shutdown_thread = worker
            try:
                worker.start()
            except RuntimeError as exc:
                self._shutdown_error = "Shutdown worker could not be started; the application remains open."
                logger.error("Shutdown worker could not start (%s).", type(exc).__name__)

    def _shutdown_workers(self) -> None:
        started_at = time.monotonic()
        warned = False
        while True:
            with self._condition:
                active_helpers = any(thread.is_alive() for thread in self._background_threads)
                if active_helpers:
                    if not warned and time.monotonic() - started_at >= _SHUTDOWN_WARNING_SECONDS:
                        warned = True
                        self._shutdown_error = (
                            "Shutdown is still waiting for background workers. "
                            "The window will remain open until they stop safely."
                        )
                        logger.error(
                            "Shutdown is still waiting for background workers: %s",
                            ", ".join(self.background_worker_names) or "controller task",
                        )
                    self._condition.wait(timeout=0.1)
                    continue

            try:
                collector_count = max(1, len(self.monitoring.manager.collectors))
                self.monitoring.stop(timeout_seconds=min(1.0, 3.0 / collector_count))
            except Exception as exc:
                logger.warning("Monitoring shutdown reported %s.", type(exc).__name__)
            try:
                self.simulation.stop(timeout_seconds=1.0)
            except Exception as exc:
                logger.warning("Simulation shutdown reported %s.", type(exc).__name__)
            remaining = self.background_worker_names
            if not remaining:
                with self._condition:
                    # Recheck helpers under the same lock used to register them.
                    if not any(thread.is_alive() for thread in self._background_threads):
                        self._shutdown_complete = True
                        self._shutdown_error = None
                        self._condition.notify_all()
                        return

            if not warned and time.monotonic() - started_at >= _SHUTDOWN_WARNING_SECONDS:
                warned = True
                with self._condition:
                    self._shutdown_error = (
                        "Shutdown is still waiting for background workers. "
                        "The window will remain open until they stop safely."
                    )
                logger.error("Shutdown is still waiting for background workers: %s", ", ".join(remaining) or "controller task")
            time.sleep(0.1)

    def _spawn_background(self, target: Callable[[], None], name: str) -> bool:
        """Track short controller tasks so shutdown can wait for their completion."""
        with self._condition:
            if self._shutdown_requested:
                return False

            def run() -> None:
                try:
                    target()
                finally:
                    with self._condition:
                        self._background_threads.discard(threading.current_thread())
                        self._condition.notify_all()

            worker = threading.Thread(target=run, name=name, daemon=True)
            self._background_threads.add(worker)
            try:
                worker.start()
            except RuntimeError as exc:
                self._background_threads.discard(worker)
                self._condition.notify_all()
                logger.warning("Background task %s could not start (%s).", name, type(exc).__name__)
                return False
            return True

    def _build_monitoring_service(self) -> MonitoringService:
        if self._custom_collectors is not None:
            collectors = self._custom_collectors
        else:
            interval = float(self._settings_state.monitoring_interval_seconds)
            collectors = (
                WindowsEventCollector(interval_seconds=interval),
                SystemProcessCollector(interval_seconds=interval),
                SystemResourceCollector(interval_seconds=max(1.0, interval)),
            )
        return MonitoringService(
            collectors=collectors,
            event_handler=self._monitoring_event_handler,
        )

    def _rebuild_monitoring_service(self) -> None:
        if self._custom_collectors is not None:
            return
        self.monitoring = self._build_monitoring_service()

    def _on_real_event(self, event: NormalizedEvent) -> None:
        try:
            self.pipeline.process_event(event)
            self._queue_event(event)
        except Exception as exc:
            self._report_error(f"A real event could not be persisted: {type(exc).__name__}.")

    def _on_simulated_event(self, event: NormalizedEvent) -> None:
        try:
            self.pipeline.process_event(event)
            self._queue_event(event)
        except Exception as exc:
            self._report_error(f"A simulated event could not be persisted: {type(exc).__name__}.")

    def _queue_event(self, event: NormalizedEvent) -> None:
        try:
            self._live_queue.put_nowait(event)
        except queue.Full:
            with self._lock:
                self._dropped_live_count += 1

    def _report_error(self, message: str) -> None:
        logger.warning("%s", message)
        self._report_message(message, is_error=True)

    def _report_message(self, message: str, *, is_error: bool = False) -> None:
        try:
            self._message_queue.put_nowait(ControllerMessage(message, is_error))
        except queue.Full:
            pass

    def _background_action(self, action: Callable[[], object], *, success: str) -> None:
        def run() -> None:
            try:
                action()
                self._report_message(success)
            except Exception as exc:
                self._report_error(f"Action could not be saved: {exc}")

        self._spawn_background(run, "OSSentinelDatabaseAction")

