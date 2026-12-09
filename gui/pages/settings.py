"""Validated application settings editor."""

from __future__ import annotations

from tkinter import messagebox
from typing import Any

import customtkinter as ctk

from gui.components import COLORS, SectionPanel
from gui.pages.base import BasePage


class SettingsPage(BasePage):
    page_title = "Settings"
    page_subtitle = "Settings are validated and persisted locally. Retention deletion requires a separate explicit action."

    def __init__(self, master: Any, controller: Any) -> None:
        super().__init__(master, controller)
        panel = SectionPanel(self, "Monitoring and data settings")
        panel.grid(row=2, column=0, sticky="ew", padx=22, pady=(0, 12))
        self.fields: dict[str, ctk.CTkEntry] = {}
        rows = (
            ("monitoring_interval_seconds", "Monitoring interval (seconds)"),
            ("failed_login_threshold", "Failed-login threshold"),
            ("failed_login_window_seconds", "Failed-login time window (seconds)"),
            ("retention_days", "Retention period (days)"),
        )
        for row, (key, label) in enumerate(rows):
            ctk.CTkLabel(panel.body, text=label, text_color=COLORS["muted"], anchor="w").grid(row=row, column=0, sticky="w", padx=(0, 15), pady=7)
            field = ctk.CTkEntry(panel.body, width=180)
            field.grid(row=row, column=1, sticky="w", pady=7)
            self.fields[key] = field
        ctk.CTkLabel(panel.body, text="Theme", text_color=COLORS["muted"]).grid(row=4, column=0, sticky="w", pady=7)
        self.theme = ctk.CTkOptionMenu(panel.body, values=["Dark", "Light", "System"], width=180)
        self.theme.grid(row=4, column=1, sticky="w", pady=7)
        ctk.CTkLabel(panel.body, text="Default source mode", text_color=COLORS["muted"]).grid(row=5, column=0, sticky="w", pady=7)
        self.source = ctk.CTkOptionMenu(panel.body, values=["SIMULATED", "REAL"], width=180)
        self.source.grid(row=5, column=1, sticky="w", pady=7)
        self.retention = ctk.CTkSwitch(panel.body, text="Enable configured retention policy")
        self.retention.grid(row=6, column=0, columnspan=2, sticky="w", pady=8)
        actions = ctk.CTkFrame(panel.body, fg_color="transparent")
        actions.grid(row=7, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        ctk.CTkButton(
            actions, text="Save settings", fg_color=COLORS["green"],
            hover_color="#75B584", text_color=COLORS["background"], command=self._save,
        ).pack(side="left", padx=(0, 8))
        ctk.CTkButton(
            actions, text="Apply retention now", fg_color=COLORS["yellow_bg"],
            hover_color=COLORS["border"], text_color=COLORS["yellow"],
            command=self._apply_retention,
        ).pack(side="left")
        self.notice = ctk.CTkLabel(panel.body, text="Retention is disabled by default. Save the policy, then explicitly apply it to delete expired records.", text_color=COLORS["yellow"], anchor="w", wraplength=700)
        self.notice.grid(row=8, column=0, columnspan=2, sticky="w", pady=(12, 0))
        panel.body.grid_columnconfigure(2, weight=1)

    def refresh(self) -> None:
        self.run_query(self.controller.get_settings, self._render_settings, self._settings_error)

    def _settings_error(self, exc: Exception) -> None:
        self.notify(f"Settings could not be loaded: {exc}", is_error=True)

    def _render_settings(self, settings: Any) -> None:
        for key in self.fields:
            field = self.fields[key]
            field.delete(0, "end")
            field.insert(0, str(getattr(settings, key)))
        self.theme.set(settings.theme_mode)
        self.source.set(settings.default_source_mode)
        self.retention.select() if settings.retention_enabled else self.retention.deselect()

    def _save(self) -> None:
        try:
            values = {key: int(field.get().strip()) for key, field in self.fields.items()}
            values.update(
                theme_mode=self.theme.get(),
                retention_enabled=bool(self.retention.get()),
                default_source_mode=self.source.get(),
            )
            self.notify("Saving settings…")
            self.run_query(
                lambda: self.controller.save_settings(**values),
                self._settings_saved,
                lambda exc: self.notify(f"Settings were not saved: {exc}", is_error=True),
            )
        except Exception as exc:
            self.notify(f"Settings were not saved: {exc}", is_error=True)

    def _settings_saved(self, result: Any) -> None:
        ctk.set_appearance_mode(result.theme_mode)
        self.notify("Settings saved.")

    def _apply_retention(self) -> None:
        if not self.retention.get():
            self.notify("Save and enable a retention policy before applying it.", is_error=True)
            return
        if messagebox.askyesno("Apply retention policy", "Delete expired events, detections, and resolved alerts according to the saved policy? This cannot be undone.", parent=self):
            self.controller.apply_retention()
            self.notify("Retention operation started in the background.")
