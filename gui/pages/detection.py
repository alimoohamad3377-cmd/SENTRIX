"""Rule configuration and persisted detection evidence."""

from __future__ import annotations

import json
from typing import Any

import customtkinter as ctk

from gui.components import COLORS, DataTable, DetailDialog, SectionPanel
from gui.pages.base import BasePage


class ThreatDetectionPage(BasePage):
    page_title = "Threat detection"
    page_subtitle = "Review enabled heuristics and configure their validated parameters. Matches are review indicators, not proof of compromise."

    def __init__(self, master: Any, controller: Any) -> None:
        super().__init__(master, controller)
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.grid(row=2, column=0, sticky="nsew", padx=22, pady=(0, 12))
        top.grid_columnconfigure((0, 1), weight=1)
        top.grid_rowconfigure(0, weight=1)
        rule_panel = SectionPanel(top, "Detection rules", subtitle="Select a rule to inspect its conditions and limits")
        rule_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self.rules_table = DataTable(rule_panel.body, (("rule_id", "Rule ID", 210), ("name", "Rule", 220), ("enabled", "Enabled", 75)), height=8)
        self.rules_table.pack(fill="both", expand=True)
        self.rules_table.tree.bind("<<TreeviewSelect>>", lambda _e: self._select_rule())

        editor = SectionPanel(top, "Selected rule", subtitle="JSON parameters are validated by the detection service")
        editor.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        self.rule_name = ctk.CTkLabel(editor.body, text="Select a rule", anchor="w", text_color=COLORS["text"])
        self.rule_name.pack(fill="x", pady=(0, 6))
        self.rule_description = ctk.CTkLabel(editor.body, text="", anchor="w", justify="left", wraplength=480, text_color=COLORS["muted"])
        self.rule_description.pack(fill="x", pady=(0, 2))
        self.rule_limitation = ctk.CTkLabel(editor.body, text="", anchor="w", justify="left", wraplength=480, text_color=COLORS["yellow"])
        self.rule_limitation.pack(fill="x", pady=(0, 8))
        self.enabled = ctk.CTkSwitch(editor.body, text="Rule enabled")
        self.enabled.pack(anchor="w", pady=(2, 8))
        self.parameters = ctk.CTkTextbox(editor.body, height=160, wrap="none", fg_color=COLORS["panel_alt"], text_color=COLORS["text"])
        self.parameters.pack(fill="both", expand=True)
        self.selected_rule: str | None = None
        ctk.CTkButton(
            editor.body, text="Validate and apply", fg_color=COLORS["green"],
            hover_color="#75B584", text_color=COLORS["background"],
            command=self._save_rule,
        ).pack(anchor="e", pady=(8, 0))

        history = SectionPanel(self, "Detection history", subtitle="Persisted rule matches and linked alert evidence")
        history.grid(row=3, column=0, sticky="nsew", padx=22, pady=(0, 22))
        self.grid_rowconfigure(3, weight=1)
        self.history_table = DataTable(history.body, (("result_id", "Detection ID", 190), ("rule_id", "Rule", 220), ("severity", "Severity", 90), ("evidence_strength", "Evidence", 100), ("evaluated_at_utc", "Evaluated", 170), ("explanation", "Explanation", 480)), height=8)
        self.history_table.pack(fill="both", expand=True)
        self.history_table.tree.bind("<Double-1>", lambda _e: self._show_detection())

    def refresh(self) -> None:
        def load() -> tuple[object, object]:
            return self.controller.list_rules(), self.controller.list_detections(limit=250)
        def render(result: tuple[object, object]) -> None:
            rules, detections = result
            self._rules = rules
            self.rules_table.set_rows(self._rules)
            if self.selected_rule and not any(r["rule_id"] == self.selected_rule for r in self._rules):
                self.selected_rule = None
            self._detections = detections
            self.history_table.set_rows(self._detections)
        def failed(exc: Exception) -> None:
            self.rules_table.set_rows((), empty_text=f"Rule configuration unavailable: {exc}")
            self.history_table.set_rows((), empty_text="Detection history unavailable.")
        self.run_query(load, render, failed)
        if self.selected_rule:
            record = next((r for r in getattr(self, "_rules", ()) if r["rule_id"] == self.selected_rule), None)
            if record:
                self._display_rule(record)

    def _select_rule(self) -> None:
        record = self.rules_table.selected_record()
        if record:
            self.selected_rule = str(record["rule_id"])
            self._display_rule(record)

    def _display_rule(self, record: Any) -> None:
        self.selected_rule = str(record["rule_id"])
        self.rule_name.configure(text=f"{record['name']}  ·  {self.selected_rule}")
        self.rule_description.configure(text=str(record.get("description", "")))
        self.rule_limitation.configure(text=f"Limit: {record.get('limitation', '')}")
        self.enabled.select() if record.get("enabled") else self.enabled.deselect()
        self.parameters.delete("1.0", "end")
        self.parameters.insert("1.0", json.dumps(record.get("parameters", {}), indent=2, ensure_ascii=False))

    def _save_rule(self) -> None:
        if not self.selected_rule:
            return
        try:
            parameters = json.loads(self.parameters.get("1.0", "end").strip() or "{}")
            if not isinstance(parameters, dict):
                raise ValueError("Parameters must be a JSON object.")
            rule_id = self.selected_rule
            enabled = bool(self.enabled.get())
            self.notify("Validating rule configuration…")
            self.run_query(
                lambda: self.controller.update_rule(rule_id, enabled=enabled, parameters=parameters),
                lambda _result: (self.notify("Rule configuration validated and saved."), self.refresh()),
                lambda exc: self.notify(f"Rule was not saved: {exc}", is_error=True),
            )
        except Exception as exc:
            self.notify(f"Rule was not saved: {exc}", is_error=True)

    def _show_detection(self) -> None:
        selected = self.history_table.selected_record()
        if selected:
            DetailDialog(self, "Detection evidence", json.dumps(selected, indent=2, ensure_ascii=False, default=str))
