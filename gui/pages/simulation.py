"""Controls for the safe, local educational event simulator."""

from __future__ import annotations

from typing import Any

import customtkinter as ctk

from collectors.simulation_collector import Scenario
from gui.components import COLORS, DataTable, SectionPanel, StatusBadge
from gui.pages.base import BasePage

_SCENARIO_LABELS = {
    Scenario.NORMAL_ACTIVITY: "Normal activity",
    Scenario.REPEATED_FAILED_LOGINS: "Repeated failed logins",
    Scenario.MULTIPLE_ACCOUNT_ATTEMPTS: "Multiple accounts · suspicious pattern",
    Scenario.MIXED_ACTIVITY: "Mixed normal and suspicious activity",
    Scenario.RESOURCE_ANOMALY: "High resource readings",
}


class SimulationCenterPage(BasePage):
    page_title = "Simulation center"
    page_subtitle = "All generated records are labeled SIMULATED and persisted separately from host observations. No logins or external commands are performed."

    def __init__(self, master: Any, controller: Any) -> None:
        super().__init__(master, controller)
        panel = SectionPanel(self, "Scenario controls", subtitle="Start only the scenario you choose")
        panel.grid(row=2, column=0, sticky="ew", padx=22, pady=(0, 12))
        controls = ctk.CTkFrame(panel.body, fg_color="transparent")
        controls.pack(fill="x")
        selector_row = ctk.CTkFrame(controls, fg_color="transparent")
        selector_row.pack(fill="x")
        self.indicator = StatusBadge(selector_row, "SIMULATION MODE", kind="simulated")
        self.indicator.pack(side="left", padx=(0, 10))
        self._scenario_values = {label: scenario.value for scenario, label in _SCENARIO_LABELS.items()}
        self.scenario = ctk.CTkOptionMenu(
            selector_row, values=list(self._scenario_values), width=285
        )
        self.scenario.set(_SCENARIO_LABELS[Scenario.NORMAL_ACTIVITY])
        self.scenario.pack(side="left", padx=(0, 8))
        self.speed = ctk.CTkEntry(selector_row, width=95, placeholder_text="1.0 seconds")
        self.speed.insert(0, "1.0")
        self.speed.pack(side="left", padx=(0, 5))
        ctk.CTkLabel(selector_row, text="seconds per event", text_color=COLORS["muted"]).pack(side="left", padx=(0, 12))
        button_row = ctk.CTkFrame(controls, fg_color="transparent")
        button_row.pack(fill="x", pady=(8, 0))
        for text, command in (("Start", self._start), ("Stop", self._stop), ("Pause", self._pause), ("Resume", self._resume), ("Single event", self._single), ("Reset", self._reset)):
            primary = text == "Start"
            ctk.CTkButton(
                button_row, text=text, width=96,
                fg_color=COLORS["green"] if primary else COLORS["panel_alt"],
                hover_color="#75B584" if primary else COLORS["border"],
                text_color=COLORS["background"] if primary else COLORS["text"],
                command=command,
            ).pack(side="left", padx=3)
        self.status = ctk.CTkLabel(panel.body, text="Simulator stopped", text_color=COLORS["muted"], anchor="w")
        self.status.pack(fill="x", pady=(10, 0))
        self.action_notice = ctk.CTkLabel(
            panel.body, text="", text_color=COLORS["muted"], anchor="w"
        )
        self.action_notice.pack(fill="x", pady=(4, 0))
        info = ctk.CTkLabel(panel.body, text="Reset stops generation and clears only the simulator's in-memory queue. Persisted events and alerts remain in the database.", text_color=COLORS["muted"], anchor="w", wraplength=950, justify="left")
        info.pack(fill="x", pady=(6, 0))
        recent = SectionPanel(self, "Recent simulated events", subtitle="Read from the persisted event repository")
        recent.grid(row=3, column=0, sticky="nsew", padx=22, pady=(0, 22))
        self.grid_rowconfigure(3, weight=1)
        self.table = DataTable(recent.body, (("occurred_at_utc", "Timestamp", 175), ("event_type", "Event type", 155), ("source_name", "Source", 110), ("actor_ref", "Username", 140), ("source_identifier", "Source identifier", 160), ("description", "Description", 440)), height=10)
        self.table.pack(fill="both", expand=True)

    def _start(self) -> None:
        try:
            interval = float(self.speed.get().strip())
            selected = self._scenario_values[self.scenario.get()]
            submitted = self.controller.start_simulation(selected, interval)
            self.action_notice.configure(
                text=(
                    f"Start requested for {_SCENARIO_LABELS[Scenario(selected)]}; "
                    "confirm RUNNING in the status line."
                    if submitted else
                    "Start was not submitted. The simulator may already be running or closing."
                ),
                text_color=COLORS["green"] if submitted else COLORS["yellow"],
            )
        except (ValueError, TypeError) as exc:
            self.action_notice.configure(
                text=f"Enter a valid event interval: {exc}", text_color=COLORS["red"]
            )

    def _single(self) -> None:
        selected = self._scenario_values[self.scenario.get()]
        submitted = self.controller.generate_single_simulated_event(selected)
        self.action_notice.configure(
            text=(
                f"Generating one activity event from {_SCENARIO_LABELS[Scenario(selected)]}; "
                "it will be labeled SIMULATED and saved if persistence succeeds."
                if submitted else
                "The event was not requested; the application may be closing."
            ),
            text_color=COLORS["cyan"] if submitted else COLORS["yellow"],
        )

    def _reset(self) -> None:
        submitted = self.controller.reset_simulation()
        self.action_notice.configure(
            text=("Reset requested. Stored events and alerts are retained." if submitted
                  else "The simulator could not start its reset action; it may be closing."),
            text_color=COLORS["muted"] if submitted else COLORS["yellow"],
        )

    def _stop(self) -> None:
        submitted = self.controller.stop_simulation()
        self.action_notice.configure(
            text=("Stop requested; the status will change when the worker exits." if submitted
                  else "No running simulation was stopped."),
            text_color=COLORS["yellow"] if submitted else COLORS["muted"],
        )

    def _pause(self) -> None:
        try:
            self.controller.pause_simulation()
            self.action_notice.configure(text="Simulation paused.", text_color=COLORS["yellow"])
        except Exception as exc:
            self.action_notice.configure(text=f"Pause failed: {exc}", text_color=COLORS["red"])

    def _resume(self) -> None:
        try:
            self.controller.resume_simulation()
            self.action_notice.configure(text="Simulation resumed.", text_color=COLORS["green"])
        except Exception as exc:
            self.action_notice.configure(text=f"Resume failed: {exc}", text_color=COLORS["red"])

    def refresh(self) -> None:
        status = self.controller.simulation.get_status().to_dict()
        state = "PAUSED" if status.get("paused") else "RUNNING" if status.get("running") else "STOPPED"
        self.status.configure(text=f"{state} · {status.get('events_collected', 0)} events generated · {status.get('last_collected_at') or 'waiting'}")
        def load() -> object:
            return self.controller.list_events(source_type="SIMULATED", limit=100)
        def render(rows: object) -> None:
            self.table.set_rows(rows)
        def failed(exc: Exception) -> None:
            self.table.set_rows((), empty_text=f"Simulation history unavailable: {exc}")
        self.run_query(load, render, failed)
