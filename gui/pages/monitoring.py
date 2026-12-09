"""Live collector controls and persisted incoming event view."""

from __future__ import annotations

from typing import Any

import customtkinter as ctk

from gui.components import COLORS, FONT_FAMILY, DataTable, DetailDialog, SectionPanel, StatusBadge
from gui.pages.base import BasePage


class LiveMonitoringPage(BasePage):
    page_title = "Live monitoring"
    page_subtitle = "Collector callbacks are processed on worker threads; pause affects this view only."

    def __init__(self, master: Any, controller: Any) -> None:
        super().__init__(master, controller)
        controls = ctk.CTkFrame(self, fg_color="transparent")
        controls.grid(row=2, column=0, sticky="ew", padx=22, pady=(0, 12))
        self.start_button = ctk.CTkButton(
            controls,
            text="Start real monitoring",
            fg_color=COLORS["accent"],
            hover_color="#75B584",
            text_color=COLORS["background"],
            command=self._start,
        )
        self.start_button.pack(side="left", padx=(0, 8))
        self.stop_button = ctk.CTkButton(
            controls,
            text="Stop",
            fg_color=COLORS["panel_alt"],
            hover_color=COLORS["border"],
            command=self._stop,
        )
        self.stop_button.pack(side="left", padx=(0, 8))
        self.pause_button = ctk.CTkButton(
            controls,
            text="Pause view updates",
            fg_color=COLORS["panel_alt"],
            hover_color=COLORS["border"],
            command=self._toggle_pause,
        )
        self.pause_button.pack(side="left", padx=(0, 16))
        self.status_text = ctk.CTkLabel(
            controls, text="Stopped", text_color=COLORS["muted"]
        )
        self.status_text.pack(side="left")

        filters = ctk.CTkFrame(self, fg_color="transparent")
        filters.grid(row=3, column=0, sticky="ew", padx=22, pady=(0, 10))
        ctk.CTkLabel(filters, text="Source", text_color=COLORS["muted"]).pack(side="left", padx=(0, 6))
        self.source_filter = ctk.CTkOptionMenu(
            filters,
            values=["ALL", "REAL", "SIMULATED", "DATASET"],
            command=lambda _value: self.refresh(),
            width=130,
        )
        self.source_filter.set("ALL")
        self.source_filter.pack(side="left", padx=(0, 14))
        ctk.CTkLabel(filters, text="Event type", text_color=COLORS["muted"]).pack(side="left", padx=(0, 6))
        self.type_filter = ctk.CTkOptionMenu(
            filters,
            values=[
                "ALL", "LOGIN_SUCCESS", "LOGIN_FAILURE", "LOGOUT", "PROCESS_START",
                "PROCESS_STOP", "RESOURCE_UPDATE", "SYSTEM_WARNING", "SIMULATION_MARKER",
            ],
            command=lambda _value: self.refresh(),
            width=190,
        )
        self.type_filter.set("ALL")
        self.type_filter.pack(side="left")

        status_panel = SectionPanel(
            self, "Collector status", subtitle="Unavailable sources remain optional"
        )
        status_panel.grid(row=4, column=0, sticky="ew", padx=22, pady=(0, 12))
        self.collector_frame = ctk.CTkFrame(status_panel.body, fg_color="transparent")
        self.collector_frame.pack(fill="x")

        events_panel = SectionPanel(self, "Incoming events", subtitle="Latest persisted records")
        events_panel.grid(row=5, column=0, sticky="nsew", padx=22, pady=(0, 22))
        self.grid_rowconfigure(5, weight=1)
        self.table = DataTable(
            events_panel.body,
            (
                ("occurred_at_utc", "Timestamp", 160),
                ("event_type", "Event type", 155),
                ("source_name", "Source", 145),
                ("actor_ref", "Username", 125),
                ("source_identifier", "Source identifier", 130),
                ("source_type", "Source type", 110),
                ("description", "Description", 300),
            ),
            height=15,
            empty_text="No events have been stored yet. Start a collector or generate educational records in Simulation Center.",
        )
        self.table.pack(fill="both", expand=True)
        self.table.tree.bind("<Double-1>", lambda _event: self._show_selected())
        self._paused = False

    def _start(self) -> None:
        self.controller.start_monitoring()
        self.status_text.configure(text="Starting collectors…", text_color=COLORS["cyan"])

    def _stop(self) -> None:
        self.controller.stop_monitoring()
        self.status_text.configure(text="Stopping collectors…", text_color=COLORS["yellow"])

    def _toggle_pause(self) -> None:
        self._paused = not self._paused
        self.pause_button.configure(
            text="Resume view updates" if self._paused else "Pause view updates"
        )
        self.status_text.configure(
            text="View paused; collectors continue" if self._paused else "View updates resumed",
            text_color=COLORS["yellow"] if self._paused else COLORS["muted"],
        )
        if not self._paused:
            self.refresh()

    def refresh(self) -> None:
        self._refresh_status()
        if self._paused:
            return
        source = self.source_filter.get()
        event_type = self.type_filter.get()

        def load() -> object:
            return self.controller.list_events(
                source_type=None if source == "ALL" else source,
                event_type=None if event_type == "ALL" else event_type,
                limit=250,
                order="desc",
            )

        def render(rows: object) -> None:
            self.table.set_rows(
                rows,
                tag_for=lambda row: _source_tag(row.get("source_type")),
            )

        def failed(exc: Exception) -> None:
            self.table.set_rows((), empty_text=f"Event feed unavailable: {exc}")

        self.run_query(load, render, failed)

    def _refresh_status(self) -> None:
        for child in self.collector_frame.winfo_children():
            child.destroy()
        statuses = self.controller.collectors_status()
        for status in statuses:
            item = ctk.CTkFrame(
                self.collector_frame,
                fg_color=COLORS["panel_alt"],
                corner_radius=8,
            )
            item.pack(side="left", padx=(0, 8), pady=2)
            name = str(status.get("name", "collector"))
            state = str(status.get("status", "UNKNOWN"))
            running = bool(status.get("running"))
            kind = "ok" if running else (
                "warning" if state in {"PERMISSION_DENIED", "UNSUPPORTED", "ERROR"} else "neutral"
            )
            ctk.CTkLabel(
                item,
                text=name.replace("_", " "),
                text_color=COLORS["text"],
                font=ctk.CTkFont(family=FONT_FAMILY, size=10, weight="bold"),
            ).pack(side="left", padx=(10, 5), pady=8)
            StatusBadge(item, state, kind=kind).pack(side="left", padx=(0, 8), pady=5)
        active = self.controller.real_monitoring_active
        self.status_text.configure(
            text="Monitoring active" if active else "No real collectors running",
            text_color=COLORS["green"] if active else COLORS["muted"],
        )

    def _show_selected(self) -> None:
        record = self.table.selected_record()
        if not record:
            return
        DetailDialog(
            self.winfo_toplevel(),
            "Incoming normalized event",
            "\n".join(f"{key}: {value}" for key, value in record.items()),
        )


def _source_tag(value: object) -> str:
    if value == "SIMULATED":
        return "simulated"
    if value == "DATASET":
        return "dataset"
    return "real" if value == "REAL" else ""
