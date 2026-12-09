"""Filtered analytics charts and safe report/export actions."""

from __future__ import annotations

from datetime import datetime, time, timezone
from typing import Any

import customtkinter as ctk

from core.event_schema import EventType
from gui.components import AnalyticsChart, COLORS, SectionPanel, matplotlib_available
from gui.pages.base import BasePage


class AnalyticsReportsPage(BasePage):
    page_title = "Analytics and reports"
    page_subtitle = "All charts and report summaries use records stored in SQLite. Empty periods and missing resource samples stay empty."

    def __init__(self, master: Any, controller: Any) -> None:
        super().__init__(master, controller)
        filters = ctk.CTkFrame(self, fg_color="transparent")
        filters.grid(row=2, column=0, sticky="ew", padx=22, pady=(0, 8))
        self.start_date = ctk.CTkEntry(filters, placeholder_text="Start date (UTC) YYYY-MM-DD", width=190)
        self.start_date.grid(row=0, column=0, padx=(0, 6), pady=3, sticky="w")
        self.end_date = ctk.CTkEntry(filters, placeholder_text="End date (UTC) YYYY-MM-DD", width=190)
        self.end_date.grid(row=0, column=1, padx=6, pady=3, sticky="w")
        self.severity = ctk.CTkOptionMenu(
            filters, values=["ALL", "LOW", "MEDIUM", "HIGH", "CRITICAL"], width=125
        )
        self.severity.set("ALL")
        self.severity.grid(row=0, column=2, padx=6, pady=3, sticky="w")
        self.status = ctk.CTkOptionMenu(
            filters, values=["ALL", "NEW", "ACKNOWLEDGED", "RESOLVED"], width=145
        )
        self.status.set("ALL")
        self.status.grid(row=0, column=3, padx=6, pady=3, sticky="w")
        self.event_type = ctk.CTkOptionMenu(
            filters,
            values=["ALL", *(item.value for item in EventType)],
            width=190,
        )
        self.event_type.set("ALL")
        self.event_type.grid(row=1, column=0, padx=(0, 6), pady=3, sticky="w")
        self.source_type = ctk.CTkOptionMenu(
            filters, values=["ALL", "REAL", "SIMULATED"], width=130
        )
        self.source_type.set("ALL")
        self.source_type.grid(row=1, column=1, padx=6, pady=3, sticky="w")
        ctk.CTkButton(
            filters, text="Apply filters", width=115, fg_color=COLORS["green"],
            hover_color="#75B584", text_color=COLORS["background"], command=self._apply_filters,
        ).grid(
            row=1, column=2, padx=6, pady=3, sticky="w"
        )
        ctk.CTkButton(
            filters, text="Clear", width=80, fg_color=COLORS["panel_alt"],
            hover_color=COLORS["border"], command=self._clear_filters,
        ).grid(row=1, column=3, padx=6, pady=3, sticky="w")

        self.summary = ctk.CTkLabel(
            self, text="Loading stored analytics…", text_color=COLORS["muted"],
            anchor="w", justify="left", wraplength=1000,
        )
        self.summary.grid(row=3, column=0, sticky="ew", padx=22, pady=(0, 8))
        self.notice = ctk.CTkLabel(
            self, text="", text_color=COLORS["yellow"], anchor="w", wraplength=1000,
        )
        self.notice.grid(row=4, column=0, sticky="ew", padx=22, pady=(0, 8))

        exports = SectionPanel(
            self, "Reports and exports",
            subtitle="Files are written exclusively beneath the configured export directory",
        )
        exports.grid(row=5, column=0, sticky="ew", padx=22, pady=(0, 12))
        event_exports = ctk.CTkFrame(exports.body, fg_color="transparent")
        event_exports.pack(fill="x", pady=(0, 6))
        for label, kind in (
            ("Events CSV", "events_csv"), ("Events JSON", "events_json"),
            ("Alerts CSV", "alerts_csv"), ("Alerts JSON", "alerts_json"),
            ("Detections JSON", "detections_json"), ("Summary JSON", "security_summary_json"),
        ):
            ctk.CTkButton(
                event_exports, text=label, width=115, fg_color=COLORS["panel_alt"],
                hover_color=COLORS["border"],
                command=lambda selected=kind: self._export(selected),
            ).pack(side="left", padx=(0, 5))
        incident = ctk.CTkFrame(exports.body, fg_color="transparent")
        incident.pack(fill="x")
        self.alert_id = ctk.CTkEntry(incident, width=370, placeholder_text="Alert ID for an incident detail report")
        self.alert_id.pack(side="left", padx=(0, 6))
        ctk.CTkButton(
            incident, text="Incident JSON", width=120, fg_color=COLORS["panel_alt"],
            hover_color=COLORS["border"],
            command=lambda: self._export_incident("incident_json"),
        ).pack(side="left", padx=3)
        self.pdf_button = ctk.CTkButton(
            incident, text="Summary PDF", width=120, fg_color=COLORS["panel_alt"],
            hover_color=COLORS["border"],
            command=lambda: self._export("security_summary_pdf"),
            state="normal" if matplotlib_available() else "disabled",
        )
        self.pdf_button.pack(side="left", padx=3)
        self.incident_pdf_button = ctk.CTkButton(
            incident, text="Incident PDF", width=120, fg_color=COLORS["panel_alt"],
            hover_color=COLORS["border"],
            command=lambda: self._export_incident("incident_pdf"),
            state="normal" if matplotlib_available() else "disabled",
        )
        self.incident_pdf_button.pack(side="left", padx=3)

        charts = ctk.CTkFrame(self, fg_color="transparent")
        charts.grid(row=6, column=0, sticky="nsew", padx=22, pady=(0, 22))
        charts.grid_columnconfigure((0, 1), weight=1, uniform="chart")
        charts.grid_rowconfigure((0, 1, 2), weight=1)
        self.events_chart = self._chart(charts, "Events timeline", 0, 0)
        self.severity_chart = self._chart(charts, "Alert severity", 0, 1)
        self.login_chart = self._chart(charts, "Login activity", 1, 0)
        self.rules_chart = self._chart(charts, "Detection rule frequency", 1, 1)
        self.resources_chart = self._chart(charts, "Historical resource usage", 2, 0, columnspan=2)
        self.grid_rowconfigure(6, weight=1)
        self._applied_filters: dict[str, object] = {}

    def _chart(
        self, master: Any, title: str, row: int, column: int, *, columnspan: int = 1
    ) -> AnalyticsChart:
        panel = SectionPanel(master, title)
        panel.grid(
            row=row, column=column, columnspan=columnspan, sticky="nsew",
            padx=(0, 7) if column == 0 and columnspan == 1 else (7, 0) if column == 1 else 0,
            pady=6,
        )
        chart = AnalyticsChart(panel.body, height=220)
        chart.pack(fill="both", expand=True)
        return chart

    def refresh(self) -> None:
        if not self._applied_filters:
            self._applied_filters = {
                "start": None, "end": None, "severity": None, "status": None,
                "event_type": None, "source_type": None,
            }
        self._load_analytics()

    def _apply_filters(self) -> None:
        try:
            start = _parse_date(self.start_date.get(), is_end=False)
            end = _parse_date(self.end_date.get(), is_end=True)
            if start is not None and end is not None and start > end:
                raise ValueError("Start date must be on or before end date.")
        except ValueError as exc:
            self.summary.configure(text=str(exc), text_color=COLORS["red"])
            return
        self._applied_filters = {
            "start": start,
            "end": end,
            "severity": _selected(self.severity.get()),
            "status": _selected(self.status.get()),
            "event_type": _selected(self.event_type.get()),
            "source_type": _selected(self.source_type.get()),
        }
        self._load_analytics()

    def _clear_filters(self) -> None:
        for entry in (self.start_date, self.end_date):
            entry.delete(0, "end")
        for menu in (self.severity, self.status, self.event_type, self.source_type):
            menu.set("ALL")
        self._apply_filters()

    def _load_analytics(self) -> None:
        filters = dict(self._applied_filters)
        self.summary.configure(text="Loading stored analytics…", text_color=COLORS["muted"])
        self.run_query(
            lambda: self.controller.analytics(**filters),
            self._render_analytics,
            lambda exc: self.summary.configure(
                text=f"Analytics unavailable: {exc}", text_color=COLORS["red"]
            ),
        )

    def _render_analytics(self, data: dict[str, object]) -> None:
        ratio = data["failed_to_successful_ratio"]
        ratio_text = "Unavailable (no stored successes)" if ratio is None else f"{ratio:.2f}:1"
        top_users = ", ".join(
            f"{row['label']} ({row['count']})" for row in data["top_usernames"][:3]
        ) or "No usernames recorded"
        top_sources = ", ".join(
            f"{row['label']} ({row['count']})" for row in data["top_source_identifiers"][:3]
        ) or "No source identifiers recorded"
        self.summary.configure(
            text=(
                f"{data['total_events']} events  ·  {data['total_detections']} detections  ·  "
                f"{data['total_alerts']} alerts  ·  failed/successful logins {ratio_text}\n"
                f"Alerts: new {data['alerts_by_status']['NEW']}  ·  "
                f"acknowledged {data['alerts_by_status']['ACKNOWLEDGED']}  ·  "
                f"resolved {data['alerts_by_status']['RESOLVED']}\n"
                f"Most frequent usernames: {top_users}  ·  Source identifiers: {top_sources}"
            ),
            text_color=COLORS["text"],
        )
        self.events_chart.set_bars(
            data["event_timeline"], title="Events timeline", ylabel="Events", color="cyan"
        )
        severity_bars = (
            tuple({"label": key, "count": value} for key, value in data["alerts_by_severity"].items())
            if data["total_alerts"] else ()
        )
        self.severity_chart.set_bars(
            severity_bars,
            title="Alert severity distribution", ylabel="Alerts", color="yellow",
        )
        self.login_chart.set_grouped_bars(
            data["login_timeline"], first_key="LOGIN_SUCCESS", second_key="LOGIN_FAILURE",
            first_label="Successful", second_label="Failed", title="Login activity",
        )
        self.rules_chart.set_bars(
            tuple({"label": item["rule_id"], "count": item["count"]} for item in data["detection_rule_frequency"]),
            title="Detection rule frequency", ylabel="Detections", color="purple",
        )
        self.resources_chart.set_lines(
            data["resource_timeline"], title="Historical resource readings",
            series=(
                ("CPU", "cpu_percent", "cyan"),
                ("Memory", "memory_percent", "purple"),
            ),
        )
        if data["resource_truncated"]:
            self.notice.configure(text="Resource chart is limited to the latest 2,000 stored samples.")
        elif not any(chart.using_matplotlib for chart in (
            self.events_chart, self.severity_chart, self.login_chart,
            self.rules_chart, self.resources_chart,
        )):
            self.notice.configure(text="Matplotlib is not installed in this environment; compact fallback charts are shown. Install requirements.txt for Matplotlib charts and PDF report export.")
        else:
            self.notice.configure(text="Resource points are stored samples only; gaps are not interpolated.")

    def _export(self, kind: str) -> None:
        filters = dict(self._applied_filters)
        self.controller.start_export(kind, filters=filters)

    def _export_incident(self, kind: str) -> None:
        alert_id = self.alert_id.get().strip()
        if not alert_id:
            self.summary.configure(text="Enter an alert ID to generate an incident detail report.", text_color=COLORS["yellow"])
            return
        self.controller.start_export(kind, alert_id=alert_id)


def _selected(value: str) -> str | None:
    return None if value.upper() == "ALL" else value


def _parse_date(value: str, *, is_end: bool) -> datetime | None:
    raw = value.strip()
    if not raw:
        return None
    try:
        day = datetime.strptime(raw, "%Y-%m-%d").date()
    except ValueError as exc:
        raise ValueError("Date filters must use UTC YYYY-MM-DD format.") from exc
    moment = time.max if is_end else time.min
    return datetime.combine(day, moment, timezone.utc)
