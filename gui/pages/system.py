"""Read-only local resource and process view."""

from __future__ import annotations

from typing import Any

import customtkinter as ctk

from gui.components import COLORS, DataTable, MetricCard, SectionPanel, StatusBadge
from gui.pages.base import BasePage


class SystemMonitorPage(BasePage):
    page_title = "System monitor"
    page_subtitle = "Read-only host snapshot. Process controls are intentionally unavailable."

    def __init__(self, master: Any, controller: Any) -> None:
        super().__init__(master, controller)
        cards = ctk.CTkFrame(self, fg_color="transparent")
        cards.grid(row=2, column=0, sticky="ew", padx=22, pady=(0, 12))
        cards.grid_columnconfigure((0, 1), weight=1)
        self.cpu = MetricCard(cards, "CPU usage", "—", "Host reading", accent="cyan")
        self.cpu.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        self.memory = MetricCard(cards, "Memory usage", "—", "Host reading", accent="purple")
        self.memory.grid(row=0, column=1, sticky="ew", padx=(6, 0))
        panel = SectionPanel(self, "Processes", subtitle="Top processes by reported CPU and memory usage")
        panel.grid(row=3, column=0, sticky="nsew", padx=22, pady=(0, 22))
        self.grid_rowconfigure(3, weight=1)
        self.status = StatusBadge(panel.body, "Waiting for first snapshot", kind="neutral")
        self.status.pack(anchor="w", pady=(0, 8))
        self.snapshot_button = ctk.CTkButton(
            panel.body,
            text="Collect one host snapshot",
            width=190,
            command=self._request_snapshot,
        )
        self.snapshot_button.pack(anchor="w", pady=(0, 8))
        self.table = DataTable(panel.body, (("pid", "PID", 100), ("name", "Process", 260), ("username", "Username", 180), ("cpu_percent", "CPU %", 100), ("memory_percent", "Memory %", 110)), height=14)
        self.table.pack(fill="both", expand=True)

    def refresh(self) -> None:
        snapshot = self.controller.system_snapshot()
        if snapshot is None:
            collecting = self.controller.system_snapshot_collecting
            self.snapshot_button.configure(state="disabled" if collecting else "normal")
            self.status.configure(
                text=("Collecting requested host snapshot…" if collecting else
                      "No snapshot collected. Use the button when you want a read-only host sample.")
            )
            return
        self.snapshot_button.configure(
            state="disabled" if self.controller.system_snapshot_collecting else "normal"
        )
        if snapshot.cpu_percent is not None:
            self.cpu.set_value(f"{snapshot.cpu_percent:.1f}%", snapshot.message)
        else:
            self.cpu.set_value("Unavailable", snapshot.message)
        if snapshot.memory_percent is not None:
            suffix = f"{snapshot.available_memory_bytes / (1024 ** 3):.1f} GiB available" if snapshot.available_memory_bytes is not None else "Host reading"
            self.memory.set_value(f"{snapshot.memory_percent:.1f}%", suffix)
        else:
            self.memory.set_value("Unavailable", snapshot.message)
        kind = "ok" if snapshot.status == "AVAILABLE" else "warning" if snapshot.status == "UNSUPPORTED" else "error"
        background = COLORS["green_bg"] if kind == "ok" else COLORS["yellow_bg"] if kind == "warning" else COLORS["red_bg"]
        self.status.configure(text=f"{snapshot.status} · {snapshot.message}", fg_color=background)
        self.status.configure(text_color=COLORS["green"] if kind == "ok" else COLORS["yellow"] if kind == "warning" else COLORS["red"])
        self.table.set_rows(snapshot.processes, empty_text="No process details were available in this snapshot.")

    def _request_snapshot(self) -> None:
        if self.controller.collect_system_snapshot():
            self.snapshot_button.configure(state="disabled")
            self.status.configure(text="Collecting requested host snapshot…")
            self.after(200, self._poll_snapshot)

    def _poll_snapshot(self) -> None:
        if not self.winfo_exists():
            return
        if self.controller.system_snapshot_collecting:
            self.after(200, self._poll_snapshot)
            return
        self.refresh()
