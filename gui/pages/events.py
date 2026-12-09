"""Historical normalized event search and detail view."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from typing import Any

import customtkinter as ctk

from gui.components import COLORS, DataTable, DetailDialog, SectionPanel
from gui.pages.base import BasePage


class SecurityEventsPage(BasePage):
    page_title = "Security events"
    page_subtitle = "Search persisted normalized events. Timestamps are shown in local time; details retain UTC."

    def __init__(self, master: Any, controller: Any) -> None:
        super().__init__(master, controller)
        filters = ctk.CTkFrame(self, fg_color="transparent")
        filters.grid(row=2, column=0, sticky="ew", padx=22, pady=(0, 12))
        primary_filters = ctk.CTkFrame(filters, fg_color="transparent")
        primary_filters.pack(fill="x", pady=(0, 6))
        date_filters = ctk.CTkFrame(filters, fg_color="transparent")
        date_filters.pack(fill="x")
        self.search_entry = ctk.CTkEntry(primary_filters, placeholder_text="Search source, user, event, or description", width=270)
        self.search_entry.pack(side="left", padx=(0, 8))
        self.source_filter = ctk.CTkOptionMenu(primary_filters, values=["ALL", "REAL", "SIMULATED", "DATASET"], width=125)
        self.source_filter.set("ALL")
        self.source_filter.pack(side="left", padx=(0, 8))
        self.type_filter = ctk.CTkOptionMenu(
            primary_filters,
            values=[
                "ALL", "LOGIN_SUCCESS", "LOGIN_FAILURE", "LOGOUT", "PROCESS_START",
                "PROCESS_STOP", "RESOURCE_UPDATE", "SYSTEM_WARNING", "SIMULATION_MARKER",
            ],
            width=180,
        )
        self.type_filter.set("ALL")
        self.type_filter.pack(side="left", padx=(0, 8))
        self.start_date = ctk.CTkEntry(date_filters, placeholder_text="From UTC date YYYY-MM-DD", width=190)
        self.start_date.pack(side="left", padx=(0, 8))
        self.end_date = ctk.CTkEntry(date_filters, placeholder_text="To UTC date YYYY-MM-DD", width=190)
        self.end_date.pack(side="left", padx=(0, 8))
        ctk.CTkButton(
            date_filters, text="Search", width=95, fg_color=COLORS["green"],
            hover_color="#75B584", text_color=COLORS["background"], command=self._search,
        ).pack(side="left")
        self.error_label = ctk.CTkLabel(self, text="", text_color=COLORS["red"], anchor="w")
        self.error_label.grid(row=3, column=0, sticky="ew", padx=22, pady=(0, 8))

        panel = SectionPanel(self, "Event history", subtitle="200 records per page")
        panel.grid(row=4, column=0, sticky="nsew", padx=22, pady=(0, 8))
        self.grid_rowconfigure(4, weight=1)
        self.table = DataTable(
            panel.body,
            (
                ("occurred_at_utc", "Timestamp", 160),
                ("event_type", "Event type", 155),
                ("event_status", "Outcome", 95),
                ("source_type", "Source type", 105),
                ("source_name", "Source", 145),
                ("actor_ref", "Username", 120),
                ("source_identifier", "Source identifier", 130),
                ("description", "Description", 320),
            ),
            height=16,
        )
        self.table.pack(fill="both", expand=True)
        self.table.tree.bind("<Double-1>", lambda _event: self._show_selected())

        pager = ctk.CTkFrame(self, fg_color="transparent")
        pager.grid(row=5, column=0, sticky="ew", padx=22, pady=(0, 20))
        self.page_label = ctk.CTkLabel(pager, text="Page 1", text_color=COLORS["muted"])
        self.page_label.pack(side="left")
        self.next_button = ctk.CTkButton(pager, text="Next", width=90, fg_color=COLORS["panel_alt"], hover_color=COLORS["border"], command=self._next_page)
        self.next_button.pack(side="right", padx=(8, 0))
        self.previous_button = ctk.CTkButton(pager, text="Previous", width=90, fg_color=COLORS["panel_alt"], hover_color=COLORS["border"], command=self._previous_page)
        self.previous_button.pack(side="right")
        self.offset = 0
        self.page_size = 200
        self._filters: dict[str, object] = {}

    def refresh(self) -> None:
        self._load()

    def _search(self) -> None:
        try:
            self._filters = {
                "search": self.search_entry.get().strip() or None,
                "source_type": None if self.source_filter.get() == "ALL" else self.source_filter.get(),
                "event_type": None if self.type_filter.get() == "ALL" else self.type_filter.get(),
                "start": _parse_date(self.start_date.get(), is_end=False),
                "end": _parse_date(self.end_date.get(), is_end=True),
            }
            self.offset = 0
            self.error_label.configure(text="")
            self._load()
        except ValueError as exc:
            self.error_label.configure(text=str(exc))

    def _load(self) -> None:
        filters = dict(self._filters)
        offset = self.offset
        def load() -> object:
            return self.controller.list_events(
                **filters,
                limit=self.page_size,
                offset=offset,
                order="desc",
            )

        def render(rows: object) -> None:
            self.table.set_rows(
                rows,
                tag_for=lambda row: _source_tag(row.get("source_type")),
                empty_text="No events match these filters. Real collection may be unavailable or simulation may not have run yet.",
            )
            self.page_label.configure(text=f"Page {offset // self.page_size + 1} • {len(rows)} records")
            self.previous_button.configure(state="normal" if offset else "disabled")
            self.next_button.configure(state="normal" if len(rows) == self.page_size else "disabled")
            self.error_label.configure(text="")
        def failed(exc: Exception) -> None:
            self.error_label.configure(text=f"Event search failed: {exc}")
            self.table.set_rows((), empty_text="Event history is unavailable.")
        self.run_query(load, render, failed)

    def _next_page(self) -> None:
        self.offset += self.page_size
        self._load()

    def _previous_page(self) -> None:
        self.offset = max(0, self.offset - self.page_size)
        self._load()

    def _show_selected(self) -> None:
        row = self.table.selected_record()
        if row is None:
            return
        DetailDialog(
            self.winfo_toplevel(),
            "Normalized event details",
            json.dumps(row, indent=2, ensure_ascii=False, default=str),
        )


def _parse_date(value: str, *, is_end: bool) -> datetime | None:
    text = value.strip()
    if not text:
        return None
    try:
        date = datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise ValueError("Dates must use UTC YYYY-MM-DD format.") from exc
    return date + timedelta(days=1, microseconds=-1) if is_end else date


def _source_tag(value: object) -> str:
    if value == "SIMULATED":
        return "simulated"
    if value == "DATASET":
        return "dataset"
    return "real" if value == "REAL" else ""
