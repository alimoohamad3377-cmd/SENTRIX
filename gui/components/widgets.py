"""Reusable dark-theme CustomTkinter dashboard widgets."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
import tkinter as tk
from tkinter import ttk
from typing import Any

import customtkinter as ctk

FONT_FAMILY = "Segoe UI"
COLORS = {
    "background": "#111315",
    "sidebar": "#15181B",
    "panel": "#1C2025",
    "panel_alt": "#23282E",
    "border": "#2B3036",
    "accent": "#8BCB9B",
    "green": "#8BCB9B",
    "yellow": "#E9B65A",
    "red": "#EF5350",
    "blue": "#6FA8DC",
    "cyan": "#6FA8DC",
    "purple": "#6FA8DC",
    "text": "#F1F3F5",
    "muted": "#929AA4",
    "green_bg": "#202A24",
    "yellow_bg": "#302A1F",
    "red_bg": "#302222",
    "blue_bg": "#202831",
    "selection": "#2A3530",
}


def configure_table_style(root: tk.Misc) -> None:
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure(
        "OSS.Treeview",
        background=COLORS["panel"],
        fieldbackground=COLORS["panel"],
        foreground=COLORS["text"],
        borderwidth=0,
        rowheight=34,
        font=(FONT_FAMILY, 10),
    )
    style.configure(
        "OSS.Treeview.Heading",
        background=COLORS["panel_alt"],
        foreground=COLORS["muted"],
        relief="flat",
        borderwidth=0,
        font=(FONT_FAMILY, 9, "bold"),
    )
    style.map(
        "OSS.Treeview",
        background=[("selected", COLORS["selection"])],
        foreground=[("selected", COLORS["text"])],
    )
    style.map("OSS.Treeview.Heading", background=[("active", COLORS["panel_alt"])])


class SectionPanel(ctk.CTkFrame):
    def __init__(
        self,
        master: Any,
        title: str,
        *,
        subtitle: str | None = None,
        **kwargs: object,
    ) -> None:
        super().__init__(
            master,
            fg_color=COLORS["panel"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=8,
            **kwargs,
        )
        self.grid_columnconfigure(0, weight=1)
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=16, pady=(14, 8))
        header.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(
            header,
            text=title,
            text_color=COLORS["text"],
            font=ctk.CTkFont(family=FONT_FAMILY, size=13, weight="bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="w")
        if subtitle:
            ctk.CTkLabel(
                header,
                text=subtitle,
                text_color=COLORS["muted"],
                font=ctk.CTkFont(family=FONT_FAMILY, size=10),
                anchor="e",
            ).grid(row=0, column=1, sticky="e", padx=(12, 0))
        self.body = ctk.CTkFrame(self, fg_color="transparent")
        self.body.grid(row=1, column=0, sticky="nsew", padx=16, pady=(0, 14))
        self.grid_rowconfigure(1, weight=1)


class MetricCard(ctk.CTkFrame):
    def __init__(
        self,
        master: Any,
        label: str,
        value: str = "—",
        hint: str = "",
        *,
        accent: str = "accent",
        icon: str = "•",
        **kwargs: object,
    ) -> None:
        super().__init__(
            master,
            fg_color=COLORS["panel"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=8,
            **kwargs,
        )
        self.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(
            self,
            text=label.upper(),
            text_color=COLORS["muted"],
            font=ctk.CTkFont(family=FONT_FAMILY, size=9, weight="bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="w", padx=(14, 0), pady=(13, 2))
        ctk.CTkLabel(
            self,
            text=icon,
            text_color=COLORS.get(accent, COLORS["accent"]),
            fg_color=COLORS["panel_alt"],
            corner_radius=6,
            width=28,
            height=28,
            font=ctk.CTkFont(family=FONT_FAMILY, size=11, weight="bold"),
        ).grid(row=0, column=1, rowspan=2, padx=(6, 12), pady=(10, 0), sticky="ne")
        self.value_label = ctk.CTkLabel(
            self,
            text=value,
            text_color=COLORS["text"],
            font=ctk.CTkFont(family=FONT_FAMILY, size=25, weight="bold"),
            anchor="w",
        )
        self.value_label.grid(row=1, column=0, sticky="w", padx=(14, 0))
        self.hint_label = ctk.CTkLabel(
            self,
            text=hint,
            text_color=COLORS["muted"],
            font=ctk.CTkFont(family=FONT_FAMILY, size=9),
            anchor="w",
        )
        self.hint_label.grid(row=2, column=0, columnspan=2, sticky="ew", padx=14, pady=(2, 13))

    def set_value(self, value: object, hint: str | None = None) -> None:
        self.value_label.configure(text=str(value))
        if hint is not None:
            self.hint_label.configure(text=hint)


class StatusBadge(ctk.CTkLabel):
    def __init__(self, master: Any, text: str, *, kind: str = "neutral", **kwargs: object) -> None:
        palette = {
            "real": (COLORS["blue_bg"], COLORS["blue"]),
            "simulated": (COLORS["blue_bg"], COLORS["blue"]),
            "ok": (COLORS["green_bg"], COLORS["green"]),
            "warning": (COLORS["yellow_bg"], COLORS["yellow"]),
            "error": (COLORS["red_bg"], COLORS["red"]),
            "neutral": (COLORS["panel_alt"], COLORS["muted"]),
            "info": (COLORS["blue_bg"], COLORS["blue"]),
            "critical": (COLORS["red_bg"], COLORS["red"]),
            "high": (COLORS["yellow_bg"], COLORS["yellow"]),
            "medium": (COLORS["yellow_bg"], COLORS["yellow"]),
            "low": (COLORS["blue_bg"], COLORS["blue"]),
        }
        background, foreground = palette.get(kind, palette["neutral"])
        super().__init__(
            master,
            text=text,
            fg_color=background,
            text_color=foreground,
            corner_radius=5,
            padx=9,
            pady=4,
            font=ctk.CTkFont(family=FONT_FAMILY, size=9, weight="bold"),
            **kwargs,
        )


class DataTable(ctk.CTkFrame):
    """Bounded, resizable Treeview with row-to-record selection mapping."""

    def __init__(
        self,
        master: Any,
        columns: Sequence[tuple[str, str, int]],
        *,
        height: int = 8,
        empty_text: str = "No records match this view.",
    ) -> None:
        super().__init__(master, fg_color="transparent")
        self.column_keys = tuple(item[0] for item in columns)
        self.tree = ttk.Treeview(
            self,
            columns=self.column_keys,
            show="headings",
            height=height,
            style="OSS.Treeview",
            selectmode="browse",
        )
        self._records: dict[str, Mapping[str, object]] = {}
        self._empty_text = empty_text
        self._empty_label = ctk.CTkLabel(
            self,
            text=empty_text,
            text_color=COLORS["muted"],
            font=ctk.CTkFont(family=FONT_FAMILY, size=11),
        )
        for key, title, width in columns:
            self.tree.heading(key, text=title.upper(), anchor="w")
            self.tree.column(key, width=width, minwidth=70, stretch=True, anchor="w")
        scrollbar = ctk.CTkScrollbar(self, orientation="vertical", command=self.tree.yview)
        horizontal = ctk.CTkScrollbar(self, orientation="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=scrollbar.set, xscrollcommand=horizontal.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")
        horizontal.grid(row=1, column=0, sticky="ew")
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.tree.tag_configure("severity_critical", foreground=COLORS["red"])
        self.tree.tag_configure("severity_high", foreground=COLORS["yellow"])
        self.tree.tag_configure("severity_medium", foreground=COLORS["yellow"])
        self.tree.tag_configure("severity_low", foreground=COLORS["blue"])
        self.tree.tag_configure("simulated", foreground=COLORS["blue"])
        self.tree.tag_configure("real", foreground=COLORS["text"])
        self.tree.tag_configure("dataset", foreground=COLORS["purple"])
        self.tree.tag_configure("row_alt", background="#202429")

    def set_rows(
        self,
        rows: Sequence[Mapping[str, object]],
        *,
        tag_for: Any = None,
        empty_text: str | None = None,
    ) -> None:
        self.tree.delete(*self.tree.get_children())
        self._records.clear()
        if empty_text is not None:
            self._empty_text = empty_text
            self._empty_label.configure(text=empty_text)
        for index, row in enumerate(rows):
            iid = f"r{index}"
            values = [_display_value(row.get(key)) for key in self.column_keys]
            tag = tag_for(row) if callable(tag_for) else None
            tags = tuple(value for value in ("row_alt" if index % 2 else None, tag) if value)
            self.tree.insert("", "end", iid=iid, values=values, tags=tags)
            self._records[iid] = row
        if rows:
            self._empty_label.grid_forget()
            self.tree.grid()
        else:
            self.tree.grid_remove()
            self._empty_label.grid(row=0, column=0, sticky="nsew", padx=10, pady=24)

    def selected_record(self) -> Mapping[str, object] | None:
        selected = self.tree.selection()
        return self._records.get(selected[0]) if selected else None


class BarChart(ctk.CTkFrame):
    """Small dependency-free bar chart drawn from service-provided values."""

    def __init__(self, master: Any, *, height: int = 190) -> None:
        super().__init__(master, fg_color="transparent")
        self.canvas = tk.Canvas(
            self,
            height=height,
            background=COLORS["panel"],
            highlightthickness=0,
            borderwidth=0,
        )
        self.canvas.pack(fill="both", expand=True)
        self._data: tuple[tuple[str, float], ...] = ()
        self._color = COLORS["accent"]
        self._color_by_label: dict[str, str] = {}
        self._bar_regions: list[tuple[float, float, float, float, str, float]] = []
        self.canvas.bind("<Configure>", lambda _event: self._draw_chart())
        self.canvas.bind("<Motion>", self._show_tooltip)
        self.canvas.bind("<Leave>", lambda _event: self.canvas.delete("hover-tip"))

    def set_data(
        self,
        values: Sequence[Mapping[str, object]],
        *,
        color: str | None = None,
        color_by_label: Mapping[str, str] | None = None,
    ) -> None:
        data = []
        for item in values:
            label = str(item.get("label", ""))
            raw = item.get("count", 0)
            number = float(raw) if isinstance(raw, (int, float)) and not isinstance(raw, bool) else 0.0
            data.append((label, max(0.0, number)))
        self._data = tuple(data)
        if color is not None:
            self._color = color
        self._color_by_label = dict(color_by_label or {})
        self._draw_chart()

    def _draw_chart(self) -> None:
        canvas = self.canvas
        canvas.delete("all")
        width = max(1, canvas.winfo_width())
        height = max(1, canvas.winfo_height())
        self._bar_regions.clear()
        left, top, right, bottom = 32, 14, width - 10, height - 32
        if not self._data:
            canvas.create_text(
                width / 2,
                height / 2,
                text="No data for this period",
                fill=COLORS["muted"],
                font=("Segoe UI", 10),
            )
            return
        maximum = max((value for _, value in self._data), default=0.0) or 1.0
        canvas.create_line(left, top, left, bottom, fill=COLORS["border"])
        canvas.create_line(left, bottom, right, bottom, fill=COLORS["border"])
        slot = max(1, (right - left) / len(self._data))
        bar_width = max(3, min(24, slot * 0.64))
        for index, (label, value) in enumerate(self._data):
            center = left + slot * (index + 0.5)
            bar_height = (bottom - top - 12) * value / maximum
            if value > 0:
                canvas.create_rectangle(
                    center - bar_width / 2,
                    bottom - bar_height,
                    center + bar_width / 2,
                    bottom,
                    fill=self._color_by_label.get(label, self._color),
                    outline="",
                )
                self._bar_regions.append((center - bar_width / 2, bottom - bar_height, center + bar_width / 2, bottom, label, value))
            if len(self._data) <= 12 or index % max(1, len(self._data) // 8) == 0:
                canvas.create_text(
                    center,
                    bottom + 14,
                    text=label,
                    fill=COLORS["muted"],
                    font=(FONT_FAMILY, 8),
                    anchor="n",
                )

    def _show_tooltip(self, event: tk.Event) -> None:
        self.canvas.delete("hover-tip")
        for x1, y1, x2, y2, label, value in self._bar_regions:
            if x1 <= event.x <= x2 and y1 <= event.y <= y2:
                text = f"{label}: {value:,.0f}"
                x = min(max(68, event.x + 44), max(68, self.canvas.winfo_width() - 68))
                y = max(15, event.y - 14)
                self.canvas.create_rectangle(x - 58, y - 12, x + 58, y + 12, fill=COLORS["panel_alt"], outline=COLORS["border"], tags="hover-tip")
                self.canvas.create_text(x, y, text=text[:24], fill=COLORS["text"], font=(FONT_FAMILY, 8), tags="hover-tip")
                break


class DetailDialog(ctk.CTkToplevel):
    def __init__(self, master: Any, title: str, body: str) -> None:
        super().__init__(master)
        self.title(title)
        self.geometry("720x560")
        self.minsize(540, 380)
        self.configure(fg_color=COLORS["background"])
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        ctk.CTkLabel(
            self,
            text=title,
            text_color=COLORS["text"],
            font=ctk.CTkFont(family=FONT_FAMILY, size=18, weight="bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=20, pady=(18, 10))
        text = ctk.CTkTextbox(
            self, wrap="word", fg_color=COLORS["panel"], text_color=COLORS["text"]
        )
        text.grid(row=1, column=0, sticky="nsew", padx=20, pady=(0, 14))
        text.insert("1.0", body)
        text.configure(state="disabled")
        ctk.CTkButton(self, text="Close", width=100, command=self.destroy).grid(
            row=2, column=0, sticky="e", padx=20, pady=(0, 18)
        )
        self.transient(master)
        self.grab_set()


def _display_value(value: object) -> str:
    if value is None:
        return "—"
    if isinstance(value, datetime):
        return value.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(value, str) and value.endswith("Z"):
        try:
            return datetime.fromisoformat(value[:-1] + "+00:00").astimezone().strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        except ValueError:
            return value
    if isinstance(value, (dict, list, tuple)):
        return str(value)
    return str(value)
