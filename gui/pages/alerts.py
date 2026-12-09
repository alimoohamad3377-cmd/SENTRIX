"""Alert review center with persisted lifecycle actions and evidence."""

from __future__ import annotations

import json
from typing import Any

import customtkinter as ctk

from gui.components import COLORS, DataTable, SectionPanel, StatusBadge
from gui.pages.base import BasePage


class AlertsCenterPage(BasePage):
    page_title = "Alerts center"
    page_subtitle = "Review rule matches as indicators. An alert is not confirmation of compromise."

    def __init__(self, master: Any, controller: Any) -> None:
        super().__init__(master, controller)
        filters = ctk.CTkFrame(self, fg_color="transparent")
        filters.grid(row=2, column=0, sticky="ew", padx=22, pady=(0, 10))
        self.search = ctk.CTkEntry(filters, placeholder_text="Search title, rule, explanation", width=250)
        self.search.pack(side="left", padx=(0, 8))
        self.severity_filter = ctk.CTkOptionMenu(
            filters, values=["ALL", "LOW", "MEDIUM", "HIGH", "CRITICAL"], width=135
        )
        self.severity_filter.set("ALL")
        self.severity_filter.pack(side="left", padx=(0, 8))
        self.status_filter = ctk.CTkOptionMenu(
            filters, values=["ALL", "NEW", "ACKNOWLEDGED", "RESOLVED"], width=150
        )
        self.status_filter.set("ALL")
        self.status_filter.pack(side="left", padx=(0, 8))
        self.source_filter = ctk.CTkOptionMenu(
            filters, values=["ALL", "REAL", "SIMULATED", "DATASET"], width=125
        )
        self.source_filter.set("ALL")
        self.source_filter.pack(side="left", padx=(0, 8))
        ctk.CTkButton(filters, text="Filter", width=90, fg_color=COLORS["panel_alt"], hover_color=COLORS["border"], command=self._apply_filters).pack(side="left")
        self._page = 0
        self._page_size = 200
        self.page_label = ctk.CTkLabel(filters, text="Page 1", text_color=COLORS["muted"])
        self.page_label.pack(side="right", padx=8)
        self.next_button = ctk.CTkButton(filters, text="Next", width=72, command=self._next_page)
        self.next_button.pack(side="right", padx=(4, 0))
        self.previous_button = ctk.CTkButton(filters, text="Previous", width=88, command=self._previous_page)
        self.previous_button.pack(side="right", padx=(4, 0))

        panel = SectionPanel(self, "Persisted alerts", subtitle="One alert per stable incident")
        panel.grid(row=3, column=0, sticky="nsew", padx=22, pady=(0, 10))
        self.grid_rowconfigure(3, weight=1)
        self.table = DataTable(
            panel.body,
            (
                ("alert_id", "Alert ID", 130),
                ("title", "Title", 220),
                ("severity", "Severity", 90),
                ("status", "Status", 105),
                ("created_at", "Creation time", 160),
                ("related_source", "Related source", 140),
                ("rule_name", "Rule", 200),
            ),
            height=10,
            empty_text="No alerts match these filters. Detection results are persisted only when a rule matches stored events.",
        )
        self.table.pack(fill="both", expand=True)
        self.table.tree.bind("<<TreeviewSelect>>", lambda _event: self._load_details())

        details = SectionPanel(self, "Evidence and response")
        details.grid(row=4, column=0, sticky="nsew", padx=22, pady=(0, 22))
        self.grid_rowconfigure(4, weight=1)
        self.badges = ctk.CTkFrame(details.body, fg_color="transparent")
        self.badges.pack(fill="x", pady=(0, 6))
        self.detail_text = ctk.CTkTextbox(
            details.body, height=185, wrap="word",
            fg_color=COLORS["panel_alt"], text_color=COLORS["text"],
        )
        self.detail_text.pack(fill="both", expand=True)
        self.detail_text.insert("1.0", "Select an alert to review its explanation, evidence, and related event IDs.")
        self.detail_text.configure(state="disabled")
        actions = ctk.CTkFrame(details.body, fg_color="transparent")
        actions.pack(fill="x", pady=(10, 0))
        self.resolution_note = ctk.CTkEntry(
            actions, placeholder_text="Optional resolution note (no secrets)", width=330
        )
        self.resolution_note.pack(side="left", padx=(0, 8))
        self.ack_button = ctk.CTkButton(
            actions, text="Acknowledge", width=115,
            fg_color=COLORS["green"], hover_color="#75B584",
            text_color=COLORS["background"], command=self._acknowledge,
        )
        self.ack_button.pack(side="left", padx=(0, 8))
        self.resolve_button = ctk.CTkButton(
            actions, text="Resolve", width=100,
            fg_color=COLORS["green"], text_color=COLORS["background"],
            hover_color="#75B584", command=self._resolve,
        )
        self.resolve_button.pack(side="left")
        self._selected: dict[str, object] | None = None

    def refresh(self) -> None:
        severity = self.severity_filter.get()
        status = self.status_filter.get()
        source_type = self.source_filter.get()
        search = self.search.get().strip() or None
        def load() -> object:
            return self.controller.list_alert_rows(
                severity=None if severity == "ALL" else severity,
                status=None if status == "ALL" else status,
                search=search,
                source_type=None if source_type == "ALL" else source_type,
                limit=self._page_size + 1,
                offset=self._page * self._page_size,
            )

        def render(alerts: object) -> None:
            results = tuple(alerts)
            visible = results[:self._page_size]
            self.table.set_rows(visible, tag_for=_tag)
            self.page_label.configure(text=f"Page {self._page + 1} · {len(visible)} alerts")
            self.previous_button.configure(state="normal" if self._page else "disabled")
            self.next_button.configure(state="normal" if len(results) > self._page_size else "disabled")
        def failed(exc: Exception) -> None:
            self.table.set_rows((), empty_text=f"Alert list unavailable: {exc}")
        self.run_query(load, render, failed)

    def _apply_filters(self) -> None:
        self._page = 0
        self.refresh()

    def _previous_page(self) -> None:
        if self._page > 0:
            self._page -= 1
            self.refresh()

    def _next_page(self) -> None:
        self._page += 1
        self.refresh()

    def _load_details(self) -> None:
        selected = self.table.selected_record()
        if selected is None:
            self._selected = None
            return
        self._selected = dict(selected)
        alert_id = str(selected["alert_id"])
        def load() -> dict[str, object]:
            return self.controller.alert_details(alert_id)
        def render(details: dict[str, object]) -> None:
            alert = details["alert"]
            detection = details["detection"] or {}
            evidence = detection.get("evidence", {}) if isinstance(detection, dict) else {}
            events = details["events"]
            audit = details["audit"]
            body = (
                f"{alert.description}\n\n"
                f"Safe investigation step: {alert.recommended_action}\n\n"
                f"Evidence strength: {alert.confidence.value}\n"
                f"Severity is a review priority, not proof of compromise.\n\n"
                f"Rule evidence:\n{json.dumps(evidence, indent=2, ensure_ascii=False, default=str)}\n\n"
                f"Related event IDs:\n{', '.join(alert.related_event_ids)}\n\n"
                f"Related event records:\n{json.dumps(events, indent=2, ensure_ascii=False, default=str)}\n\n"
                f"Audit history:\n{json.dumps(audit, indent=2, ensure_ascii=False, default=str)}"
            )
            self._set_detail(body)
            for child in self.badges.winfo_children():
                child.destroy()
            StatusBadge(self.badges, alert.source_type.value, kind="simulated" if alert.source_type.value == "SIMULATED" else "real").pack(side="left", padx=(0, 8))
            StatusBadge(self.badges, alert.severity.value, kind=_severity_kind(alert.severity.value)).pack(side="left", padx=(0, 8))
            StatusBadge(self.badges, alert.status.value, kind="neutral").pack(side="left")
            can_ack = alert.status.value == "NEW"
            can_resolve = alert.status.value != "RESOLVED"
            self.ack_button.configure(state="normal" if can_ack else "disabled")
            self.resolve_button.configure(state="normal" if can_resolve else "disabled")
        def failed(exc: Exception) -> None:
            self._set_detail(f"Alert details could not be loaded: {exc}")
        self.run_query(load, render, failed)

    def _set_detail(self, body: str) -> None:
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", "end")
        self.detail_text.insert("1.0", body)
        self.detail_text.configure(state="disabled")

    def _acknowledge(self) -> None:
        if self._selected:
            self.controller.acknowledge_alert_async(str(self._selected["alert_id"]))

    def _resolve(self) -> None:
        if self._selected:
            note = self.resolution_note.get().strip() or None
            self.controller.resolve_alert_async(str(self._selected["alert_id"]), note)
            self.resolution_note.delete(0, "end")


def _tag(row: Any) -> str:
    severity = str(row.get("severity", "")).upper()
    if severity == "CRITICAL":
        return "severity_critical"
    if severity == "HIGH":
        return "severity_high"
    if severity == "MEDIUM":
        return "severity_medium"
    return ""


def _severity_kind(value: str) -> str:
    if value == "CRITICAL":
        return "critical"
    if value == "HIGH":
        return "high"
    if value == "MEDIUM":
        return "warning"
    return "info"
