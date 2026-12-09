"""Reusable Matplotlib charts embedded in CustomTkinter, with a safe fallback."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import importlib.util
from typing import Any

import customtkinter as ctk

from gui.components.widgets import BarChart, COLORS, FONT_FAMILY


def matplotlib_available() -> bool:
    if importlib.util.find_spec("matplotlib") is None:
        return False
    try:
        from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg  # noqa: F401
        from matplotlib.figure import Figure  # noqa: F401
    except (ImportError, RuntimeError, OSError):
        return False
    return True


class AnalyticsChart(ctk.CTkFrame):
    """Line and bar chart panel; values are supplied by AnalyticsService."""

    def __init__(self, master: Any, *, height: int = 220) -> None:
        super().__init__(master, fg_color="transparent")
        self._height = height
        self._figure: Any = None
        self._axis: Any = None
        self._canvas: Any = None
        self._fallback: BarChart | None = None
        self._hover_targets: list[tuple[Any, ...]] = []
        self._annotation: Any = None
        try:
            from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
            from matplotlib.figure import Figure
        except (ImportError, RuntimeError, OSError):
            self._fallback = BarChart(self, height=height)
            self._fallback.pack(fill="both", expand=True)
        else:
            self._figure = Figure(figsize=(5.2, max(1.7, height / 100)), dpi=100)
            self._figure.set_facecolor(COLORS["panel"])
            self._axis = self._figure.add_subplot(111)
            self._canvas = FigureCanvasTkAgg(self._figure, master=self)
            self._canvas.get_tk_widget().configure(highlightthickness=0, borderwidth=0)
            self._canvas.get_tk_widget().pack(fill="both", expand=True)
            self._prepare_axis("", "")
            self._canvas.mpl_connect("motion_notify_event", self._show_tooltip)
            self._show_empty()

    @property
    def using_matplotlib(self) -> bool:
        return self._fallback is None

    def set_bars(
        self,
        values: Sequence[Mapping[str, object]],
        *,
        title: str,
        ylabel: str = "Records",
        color: str = "accent",
    ) -> None:
        labels = [str(item.get("label", "")) for item in values]
        numbers = [_number(item.get("count")) for item in values]
        if self._fallback is not None:
            self._fallback.set_data(values, color=COLORS.get(color, color))
            return
        self._prepare_axis(title, ylabel)
        self._hover_targets.clear()
        if not labels:
            self._show_empty()
        else:
            bars = self._axis.bar(range(len(labels)), numbers, color=COLORS.get(color, color), width=0.72)
            self._hover_targets.extend((bar, f"{label}: {number:,.0f}") for bar, label, number in zip(bars, labels, numbers))
            self._axis.set_xticks(range(len(labels)), labels)
            self._rotate_labels(labels)
        self._canvas.draw_idle()

    def set_grouped_bars(
        self,
        values: Sequence[Mapping[str, object]],
        *,
        first_key: str,
        second_key: str,
        first_label: str,
        second_label: str,
        title: str,
    ) -> None:
        labels = [str(item.get("label", "")) for item in values]
        if self._fallback is not None:
            flattened = tuple(
                {"label": f"{item.get('label', '')} S", "count": item.get(first_key, 0)}
                for item in values
            ) + tuple(
                {"label": f"{item.get('label', '')} F", "count": item.get(second_key, 0)}
                for item in values
            )
            self._fallback.set_data(flattened, color=COLORS["yellow"])
            return
        self._prepare_axis(title, "Events")
        self._hover_targets.clear()
        if not labels:
            self._show_empty()
        else:
            first = [_number(item.get(first_key)) for item in values]
            second = [_number(item.get(second_key)) for item in values]
            locations = list(range(len(labels)))
            width = 0.38
            first_bars = self._axis.bar([x - width / 2 for x in locations], first, width, label=first_label, color=COLORS["green"])
            second_bars = self._axis.bar([x + width / 2 for x in locations], second, width, label=second_label, color=COLORS["red"])
            self._hover_targets.extend((bar, f"{label} · {first_label}: {number:,.0f}") for bar, label, number in zip(first_bars, labels, first))
            self._hover_targets.extend((bar, f"{label} · {second_label}: {number:,.0f}") for bar, label, number in zip(second_bars, labels, second))
            self._axis.set_xticks(locations, labels)
            self._rotate_labels(labels)
            self._axis.legend(frameon=False, labelcolor=COLORS["muted"], fontsize=8)
        self._canvas.draw_idle()

    def set_lines(
        self,
        values: Sequence[Mapping[str, object]],
        *,
        title: str,
        series: Sequence[tuple[str, str, str]],
        ylabel: str = "Percent",
    ) -> None:
        labels = [str(item.get("timestamp_utc", item.get("label", ""))) for item in values]
        if self._fallback is not None:
            flattened = tuple(
                {"label": item.get("timestamp_utc", ""), "count": item.get(key)}
                for item in values for _name, key, _color in series
                if _number_or_none(item.get(key)) is not None
            )
            self._fallback.set_data(flattened, color=COLORS["cyan"])
            return
        self._prepare_axis(title, ylabel)
        self._hover_targets.clear()
        if not labels:
            self._show_empty()
        else:
            for name, key, color in series:
                y_values = [_number_or_none(item.get(key)) for item in values]
                if any(value is not None for value in y_values):
                    line, = self._axis.plot(
                        range(len(labels)), y_values, label=name,
                        color=COLORS.get(color, color), linewidth=1.8, marker="o", markersize=3,
                    )
                    self._hover_targets.append((line, labels, y_values, name))
            self._axis.set_xticks(range(len(labels)), labels)
            self._rotate_labels(labels)
            if self._axis.lines:
                self._axis.legend(frameon=False, labelcolor=COLORS["muted"], fontsize=8)
        self._canvas.draw_idle()

    def _prepare_axis(self, title: str, ylabel: str) -> None:
        axis = self._axis
        axis.clear()
        axis.set_facecolor(COLORS["panel"])
        axis.set_title(title, loc="left", color=COLORS["text"], fontsize=10, pad=8)
        axis.set_ylabel(ylabel, color=COLORS["muted"], fontsize=8)
        axis.tick_params(axis="both", colors=COLORS["muted"], labelsize=7)
        axis.title.set_fontfamily(FONT_FAMILY)
        axis.xaxis.label.set_fontfamily(FONT_FAMILY)
        axis.yaxis.label.set_fontfamily(FONT_FAMILY)
        axis.grid(axis="y", color=COLORS["border"], linewidth=0.6, alpha=0.75)
        axis.set_axisbelow(True)
        for spine in axis.spines.values():
            spine.set_color(COLORS["border"])
        self._annotation = axis.annotate(
            "", xy=(0, 0), xytext=(8, 8), textcoords="offset points",
            bbox={"boxstyle": "round,pad=0.35", "fc": COLORS["panel_alt"], "ec": COLORS["border"]},
            color=COLORS["text"], fontsize=8, fontfamily=FONT_FAMILY,
        )
        self._annotation.set_visible(False)

    def _show_tooltip(self, event: Any) -> None:
        if self._axis is None or self._annotation is None:
            return
        if event.inaxes != self._axis:
            if self._annotation.get_visible():
                self._annotation.set_visible(False)
                self._canvas.draw_idle()
            return
        for target in self._hover_targets:
            artist = target[0]
            hit, details = artist.contains(event)
            if not hit:
                continue
            if len(target) == 2:
                label = target[1]
                point = (event.xdata, event.ydata)
            else:
                labels, values, name = target[1:]
                indices = details.get("ind", ())
                if len(indices) == 0:
                    continue
                index = int(indices[0])
                value = values[index]
                if value is None:
                    continue
                label = f"{name} · {labels[index]}: {value:.1f}"
                point = (index, value)
            self._annotation.xy = point
            self._annotation.set_text(label)
            self._annotation.set_visible(True)
            self._canvas.draw_idle()
            return
        if self._annotation.get_visible():
            self._annotation.set_visible(False)
            self._canvas.draw_idle()

    def _show_empty(self) -> None:
        self._axis.text(
            0.5, 0.5, "No stored data for these filters",
            transform=self._axis.transAxes, ha="center", va="center",
            color=COLORS["muted"], fontsize=9,
        )

    def _rotate_labels(self, labels: Sequence[str]) -> None:
        if len(labels) > 5:
            for tick in self._axis.get_xticklabels():
                tick.set_rotation(35)
                tick.set_horizontalalignment("right")
        self._figure.tight_layout(pad=1.1)


def _number(value: object) -> float:
    number = _number_or_none(value)
    return 0.0 if number is None else number


def _number_or_none(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)
