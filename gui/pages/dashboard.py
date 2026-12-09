"""Database-backed overview dashboard."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import customtkinter as ctk

from gui.components import AnalyticsChart, BarChart, COLORS, FONT_FAMILY, DataTable, DetailDialog, MetricCard, SectionPanel, StatusBadge
from gui.pages.base import BasePage


class DashboardPage(BasePage):
    page_title = "Security overview"
    page_subtitle = "A live view of locally collected, normalized, and persisted activity."

    def __init__(self, master: Any, controller: Any) -> None:
        super().__init__(master, controller)
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)

        self.notice = ctk.CTkLabel(
            self,
            text="",
            fg_color=COLORS["panel_alt"],
            text_color=COLORS["muted"],
            corner_radius=8,
            anchor="w",
            padx=12,
            pady=8,
        )
        self.notice.grid(row=2, column=0, columnspan=2, sticky="ew", padx=22, pady=(0, 12))

        metrics = ctk.CTkFrame(self, fg_color="transparent")
        metrics.grid(row=3, column=0, columnspan=2, sticky="ew", padx=22, pady=(0, 12))
        for column in range(4):
            metrics.grid_columnconfigure(column, weight=1, uniform="metric")
        self.metric_cards = {
            "total_events": MetricCard(metrics, "Total events", accent="blue", icon="EV"),
            "total_detections": MetricCard(metrics, "Threats detected", accent="yellow", icon="DT"),
            "failed_login_count": MetricCard(metrics, "Failed login attempts", accent="red", icon="AU"),
            "blocked_attempts": MetricCard(
                metrics, "Blocked attempts", "—", "Blocking is not performed by this monitor.",
                accent="muted", icon="BL",
            ),
        }
        for column, card in enumerate(self.metric_cards.values()):
            card.grid(row=0, column=column, sticky="nsew", padx=4)

        source_panel = SectionPanel(
            self, "Event provenance", subtitle="Lifetime stored event counts"
        )
        source_panel.grid(row=4, column=0, sticky="nsew", padx=(22, 6), pady=(0, 12))
        self.real_count = ctk.CTkLabel(
            source_panel.body, text="REAL  —", text_color=COLORS["green"],
            font=ctk.CTkFont(family=FONT_FAMILY, size=14, weight="bold"),
        )
        self.real_count.pack(side="left", padx=(0, 18))
        self.simulated_count = ctk.CTkLabel(
            source_panel.body, text="SIMULATED  —", text_color=COLORS["cyan"],
            font=ctk.CTkFont(family=FONT_FAMILY, size=14, weight="bold"),
        )
        self.simulated_count.pack(side="left")
        self.dataset_count = ctk.CTkLabel(
            source_panel.body, text="DATASET  —", text_color=COLORS["purple"],
            font=ctk.CTkFont(family=FONT_FAMILY, size=14, weight="bold"),
        )
        self.dataset_count.pack(side="left", padx=(18, 0))

        resource_panel = SectionPanel(
            self, "Current resources", subtitle="Read-only observation"
        )
        resource_panel.grid(row=4, column=1, sticky="nsew", padx=(6, 22), pady=(0, 12))
        resource_row = ctk.CTkFrame(resource_panel.body, fg_color="transparent")
        resource_row.pack(fill="x")
        self.cpu_value = ctk.CTkLabel(
            resource_row, text="CPU  —", text_color=COLORS["text"],
            font=ctk.CTkFont(family=FONT_FAMILY, size=13, weight="bold"),
        )
        self.cpu_value.pack(side="left", padx=(0, 20))
        self.memory_value = ctk.CTkLabel(
            resource_row, text="Memory  —", text_color=COLORS["text"],
            font=ctk.CTkFont(family=FONT_FAMILY, size=13, weight="bold"),
        )
        self.memory_value.pack(side="left")
        self.resource_badge = StatusBadge(resource_row, "UNAVAILABLE")
        self.resource_badge.pack(side="right")
        self.resource_note = ctk.CTkLabel(
            resource_panel.body,
            text="CPU and memory values are observations, not evidence of an attack.",
            text_color=COLORS["muted"],
            font=ctk.CTkFont(family=FONT_FAMILY, size=9),
            anchor="w",
        )
        self.resource_note.pack(fill="x", pady=(6, 0))

        charts = ctk.CTkFrame(self, fg_color="transparent")
        charts.grid(row=5, column=0, columnspan=2, sticky="ew", padx=18, pady=(0, 12))
        charts.grid_columnconfigure(0, weight=2, uniform="overview_charts")
        charts.grid_columnconfigure(1, weight=1, uniform="overview_charts")
        charts.grid_columnconfigure(2, weight=1, uniform="overview_charts")
        self.events_chart = self._chart_panel(
            charts, "Security activity · last 24 hours", 0, chart_type="line"
        )
        self.severity_chart = self._chart_panel(charts, "Alerts by severity", 1)
        self.sources_chart = self._chart_panel(charts, "Event sources", 2)

        recent_events_panel = SectionPanel(
            self, "Live system activity",
            subtitle="Event rows have no severity unless a detection rule matches.",
        )
        recent_events_panel.grid(row=6, column=0, sticky="nsew", padx=(22, 6), pady=(0, 22))
        self.events_table = DataTable(
            recent_events_panel.body,
            (
                ("occurred_at_utc", "Timestamp", 148),
                ("source_ip", "Source IP", 125),
                ("event_type", "Event type", 140),
                ("description", "Description", 270),
                ("severity", "Severity", 85),
                ("status", "Status", 100),
                ("source_type", "Origin", 90),
            ),
            height=7,
        )
        self.events_table.pack(fill="both", expand=True)
        self.events_table.tree.bind("<Double-1>", lambda _event: self._show_event())

        recent_alerts_panel = SectionPanel(self, "Recent security alerts")
        recent_alerts_panel.grid(row=6, column=1, sticky="nsew", padx=(6, 22), pady=(0, 22))
        self.alerts_table = DataTable(
            recent_alerts_panel.body,
            (
                ("title", "Alert type", 180),
                ("source_ip", "Source IP", 110),
                ("created_at", "Timestamp", 140),
                ("severity", "Severity", 88),
                ("status", "Status", 110),
            ),
            height=7,
        )
        self.alerts_table.pack(fill="both", expand=True)
        self.alerts_table.tree.bind("<Double-1>", lambda _event: self._show_alert())

    def _chart_panel(
        self, master: Any, title: str, column: int, *, chart_type: str = "bar"
    ) -> Any:
        subtitle = "Detected events · no unrecorded values are interpolated" if chart_type == "line" else None
        panel = SectionPanel(master, title, subtitle=subtitle)
        panel.grid(row=0, column=column, sticky="nsew", padx=4)
        chart = AnalyticsChart(panel.body, height=185) if chart_type == "line" else BarChart(panel.body, height=185)
        chart.pack(fill="both", expand=True)
        return chart

    def refresh(self) -> None:
        self.run_query(
            self._load_dashboard,
            self._render_overview,
            self._overview_error,
        )

    def _overview_error(self, exc: Exception) -> None:
        self.notice.configure(
            text=f"Dashboard data could not be loaded: {exc}",
            text_color=COLORS["red"],
        )

    def _load_dashboard(self) -> tuple[dict[str, object], dict[str, object], object, tuple[dict[str, object], ...], tuple[dict[str, object], ...]]:
        data = self.controller.overview(hours=24)
        analytics = self.controller.analytics()
        snapshot = self.controller.system_snapshot()
        event_rows = tuple(
            dict(row)
            | {
                "source_ip": row.get("source_identifier"),
                "severity": "—",
                "status": row.get("event_status") or "—",
            }
            for row in data["recent_events"]
        )
        alert_rows = []
        for alert in data["recent_alerts"]:
            row = alert.to_dict()
            source_ip = None
            try:
                details = self.controller.alert_details(alert.alert_id)
                for event in details.get("events", ()):
                    if isinstance(event, Mapping):
                        candidate = event.get("source_ip") or event.get("source_identifier")
                    else:
                        candidate = getattr(event, "source_ip", None)
                    if candidate:
                        source_ip = candidate
                        break
            except Exception:
                source_ip = None
            alert_rows.append(row | {"source_ip": source_ip or "—"})
        return data, analytics, snapshot, event_rows, tuple(alert_rows)

    def _render_overview(
        self,
        result: tuple[dict[str, object], dict[str, object], object, tuple[dict[str, object], ...], tuple[dict[str, object], ...]],
    ) -> None:
        data, analytics, snapshot, event_rows, alert_rows = result
        self.notice.configure(text="", fg_color="transparent")
        hints = {
            "total_events": (
                f"REAL {data['real_events']}  •  SIMULATED {data['simulated_events']}"
                f"  •  DATASET {data.get('dataset_events', 0)}"
            ),
            "total_detections": "Rule matches, not confirmed attacks",
            "failed_login_count": "From stored login events",
        }
        for key, card in self.metric_cards.items():
            if key in hints:
                card.set_value(analytics[key], hints[key])
        self.real_count.configure(text=f"REAL  {data['real_events']}")
        self.simulated_count.configure(text=f"SIMULATED  {data['simulated_events']}")
        self.dataset_count.configure(text=f"DATASET  {data.get('dataset_events', 0)}")
        self.events_chart.set_lines(
            data["event_series"],
            title="",
            series=(("Events", "count", "green"),),
            ylabel="Events",
        )
        severity_counts = data["alerts_by_severity"]
        self.severity_chart.set_data(
            tuple(
                {"label": severity, "count": severity_counts.get(severity, 0)}
                for severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
            ),
            color=COLORS["yellow"],
            color_by_label={
                "CRITICAL": COLORS["red"],
                "HIGH": COLORS["yellow"],
                "MEDIUM": COLORS["yellow"],
                "LOW": COLORS["blue"],
            },
        )
        self.sources_chart.set_data(data["event_sources"], color=COLORS["blue"])
        self.events_table.set_rows(
            event_rows,
            tag_for=lambda row: _source_tag(row.get("source_type")),
        )
        self.alerts_table.set_rows(
            alert_rows,
            tag_for=_alert_tag,
        )
        self._update_resources(data.get("resource"), snapshot)
        if data["total_events"] == 0:
            self.notice.configure(
                text=(
                    "Welcome to OS Sentinel. Your local database is ready. No events are "
                    "generated automatically; open Simulation Center and start Normal Activity "
                    "to explore clearly labeled sample records. Real monitoring is optional."
                ),
                text_color=COLORS["text"],
                fg_color=COLORS["panel_alt"],
            )
        elif data["real_events"] == 0:
            self.notice.configure(
                text="No REAL events have been recorded yet. Start real monitoring to collect available host events, or open Simulation Center for clearly labeled educational events.",
                text_color=COLORS["muted"],
                fg_color=COLORS["panel_alt"],
            )

    def _update_resources(self, stored: object, snapshot: object) -> None:
        if snapshot is not None and snapshot.status == "AVAILABLE":
            cpu = snapshot.cpu_percent
            memory = snapshot.memory_percent
            source_type = "REAL"
            if cpu is None and memory is None:
                self._show_stored_resource(stored)
                return
            self.cpu_value.configure(text=f"CPU  {_percent(cpu)}")
            self.memory_value.configure(text=f"Memory  {_percent(memory)}")
            self.resource_badge.configure(text="REAL", fg_color=COLORS["blue_bg"], text_color=COLORS["blue"])
            self.resource_note.configure(text="Current read-only host snapshot. High use is not proof of an attack.")
            return
        if self._show_stored_resource(stored):
            return
        message = snapshot.message if snapshot is not None else "Waiting for a resource observation."
        self.cpu_value.configure(text="CPU  Unavailable")
        self.memory_value.configure(text="Memory  Unavailable")
        self.resource_badge.configure(text="UNAVAILABLE", fg_color=COLORS["panel_alt"], text_color=COLORS["muted"])
        self.resource_note.configure(text=message)

    def _show_stored_resource(self, stored: object) -> bool:
        if not isinstance(stored, dict) or (
            stored.get("cpu_percent") is None and stored.get("memory_percent") is None
        ):
            return False
        self.cpu_value.configure(text=f"CPU  {_percent(stored.get('cpu_percent'))}")
        self.memory_value.configure(text=f"Memory  {_percent(stored.get('memory_percent'))}")
        source_type = stored.get("source_type")
        text = str(source_type) if source_type in {"REAL", "SIMULATED", "DATASET"} else "Unavailable"
        color = COLORS["blue"] if source_type == "SIMULATED" else COLORS["purple"] if source_type == "DATASET" else COLORS["text"]
        self.resource_badge.configure(
            text=text,
            fg_color=COLORS["blue_bg"],
            text_color=color,
        )
        self.resource_note.configure(text="Latest stored resource reading; this is an observation, not a confirmed attack.")
        return True

    def _show_event(self) -> None:
        row = self.events_table.selected_record()
        if not row:
            return
        DetailDialog(
            self.winfo_toplevel(),
            "Security event",
            json.dumps(row, indent=2, ensure_ascii=False, default=str),
        )

    def _show_alert(self) -> None:
        row = self.alerts_table.selected_record()
        if not row:
            return
        def load() -> dict[str, object]:
            return self.controller.alert_details(str(row["alert_id"]))

        def show(details: dict[str, object]) -> None:
            body = json.dumps(
                {
                    "alert": details["alert"].to_dict(),
                    "detection": details["detection"],
                    "events": details["events"],
                    "audit": details["audit"],
                },
                indent=2,
                ensure_ascii=False,
                default=str,
            )

            DetailDialog(self.winfo_toplevel(), str(row.get("title", "Alert details")), body)

        def failed(exc: Exception) -> None:
            body = f"Alert details are unavailable: {exc}"
            DetailDialog(self.winfo_toplevel(), str(row.get("title", "Alert details")), body)

        self.run_query(load, show, failed)


def _percent(value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "Unavailable"
    return f"{value:.1f}%"


def _alert_tag(row: Any) -> str:
    severity = str(row.get("severity", "")).upper()
    if severity == "CRITICAL":
        return "severity_critical"
    if severity == "HIGH":
        return "severity_high"
    if severity == "MEDIUM":
        return "severity_medium"
    return ""


def _source_tag(value: object) -> str:
    if value == "SIMULATED":
        return "simulated"
    if value == "DATASET":
        return "dataset"
    return "real" if value == "REAL" else ""
