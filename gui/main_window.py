"""Responsive CustomTkinter shell for the OS Sentinel dashboard."""

from __future__ import annotations

import logging
import time
import tkinter as tk
from datetime import datetime
from typing import Any

try:
    import customtkinter as ctk
except ImportError as exc:  # Keep application/package imports useful before setup.
    ctk = None
    _CUSTOMTKINTER_IMPORT_ERROR: ImportError | None = exc
else:
    _CUSTOMTKINTER_IMPORT_ERROR = None

from config.settings import Settings

logger = logging.getLogger("os_sentinel.gui")


def run_main_window(settings: Settings) -> None:
    """Create the dashboard window and run its Tk event loop."""
    if ctk is None:
        raise RuntimeError(
            "CustomTkinter is unavailable. Activate .venv and install requirements.txt."
        ) from _CUSTOMTKINTER_IMPORT_ERROR

    # Page imports are delayed so `import app` remains useful without GUI extras.
    from gui.components import COLORS, FONT_FAMILY, StatusBadge, configure_table_style
    from gui.controllers import DashboardController
    from gui.pages.alerts import AlertsCenterPage
    from gui.pages.dashboard import DashboardPage
    from gui.pages.detection import ThreatDetectionPage
    from gui.pages.events import SecurityEventsPage
    from gui.pages.monitoring import LiveMonitoringPage
    from gui.pages.reports import AnalyticsReportsPage
    from gui.pages.settings import SettingsPage
    from gui.pages.simulation import SimulationCenterPage
    from gui.pages.system import SystemMonitorPage
    from gui.pages.base import shutdown_query_pool, submit_query

    _install_ctk_resize_guard()
    controller = DashboardController(settings)
    persisted_theme = controller.get_settings().theme_mode
    ctk.set_appearance_mode(persisted_theme)
    ctk.set_default_color_theme(settings.color_theme)
    try:
        window = ctk.CTk()
    except Exception:
        controller.shutdown()
        raise
    window.title(f"{settings.app_name}  ·  {settings.app_version}")
    window.geometry("1440x920")
    window.minsize(960, 640)
    window.configure(fg_color=COLORS["background"])
    configure_table_style(window)
    window.grid_columnconfigure(1, weight=1)
    window.grid_rowconfigure(1, weight=1)

    pages: dict[str, Any] = {}
    active_page: str | None = None
    closing = False
    status_future: Any = None
    next_refresh_at = 0.0
    next_status_at = 0.0

    sidebar = ctk.CTkFrame(window, width=232, corner_radius=0, fg_color=COLORS["sidebar"])
    sidebar.grid(row=0, column=0, rowspan=2, sticky="nsew")
    sidebar.grid_propagate(False)
    sidebar.grid_columnconfigure(0, weight=1)
    sidebar.grid_rowconfigure(13, weight=1)
    brand = ctk.CTkFrame(sidebar, fg_color="transparent")
    brand.grid(row=0, column=0, sticky="ew", padx=16, pady=(20, 5))
    brand.grid_columnconfigure(1, weight=1)
    brand_mark = ctk.CTkLabel(
        brand, text="ID", width=36, height=36, corner_radius=8,
        fg_color=COLORS["panel_alt"], text_color=COLORS["text"],
        font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
    )
    brand_mark.grid(row=0, column=0, rowspan=2, padx=(0, 10))
    brand_name = ctk.CTkLabel(
        brand, text="INTRUSION\nDETECTION", text_color=COLORS["text"],
        font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"), anchor="w", justify="left",
    )
    brand_name.grid(row=0, column=1, sticky="w")
    brand_subtitle = ctk.CTkLabel(
        brand, text=f"OS Sentinel  ·  v{settings.app_version}",
        text_color=COLORS["muted"], font=ctk.CTkFont(family=FONT_FAMILY, size=9), anchor="w",
    )
    brand_subtitle.grid(row=1, column=1, sticky="w", pady=(2, 0))

    sidebar_toggle = ctk.CTkButton(
        sidebar, text="Collapse sidebar  ‹", height=32, anchor="w",
        fg_color="transparent", hover_color=COLORS["panel_alt"], text_color=COLORS["muted"],
        font=ctk.CTkFont(family=FONT_FAMILY, size=10), command=lambda: toggle_sidebar(),
    )
    sidebar_toggle.grid(row=2, column=0, sticky="ew", padx=12, pady=(4, 10))
    ctk.CTkFrame(sidebar, height=1, fg_color=COLORS["border"]).grid(
        row=3, column=0, sticky="ew", padx=14, pady=(0, 8)
    )

    topbar = ctk.CTkFrame(window, height=72, corner_radius=0, fg_color=COLORS["panel"])
    topbar.grid(row=0, column=1, sticky="ew")
    topbar.grid_propagate(False)
    topbar.grid_columnconfigure(0, weight=1)
    heading = ctk.CTkLabel(
        topbar, text="Overview", text_color=COLORS["text"],
        font=ctk.CTkFont(family=FONT_FAMILY, size=17, weight="bold"), anchor="w",
    )
    heading.grid(row=0, column=0, sticky="w", padx=22, pady=17)
    mode_badge = StatusBadge(topbar, "IDLE", kind="neutral")
    mode_badge.grid(row=0, column=1, padx=(8, 5), pady=17)
    collectors_badge = StatusBadge(topbar, "COLLECTORS STOPPED", kind="neutral")
    collectors_badge.grid(row=0, column=2, padx=5, pady=17)
    data_badge = StatusBadge(topbar, "LOCAL DATA READY", kind="ok")
    data_badge.grid(row=0, column=3, padx=5, pady=17)
    alert_badge = StatusBadge(topbar, "0 NEW ALERTS", kind="neutral")
    alert_badge.grid(row=0, column=4, padx=5, pady=17)
    clock_label = ctk.CTkLabel(
        topbar, text="", text_color=COLORS["muted"],
        font=ctk.CTkFont(family=FONT_FAMILY, size=10), anchor="e",
    )
    clock_label.grid(row=0, column=5, sticky="e", padx=(6, 20), pady=17)

    content = ctk.CTkFrame(window, fg_color=COLORS["background"], corner_radius=0)
    content.grid(row=1, column=1, sticky="nsew")
    content.grid_rowconfigure(0, weight=1)
    content.grid_columnconfigure(0, weight=1)
    page_types = (
        ("Overview", "◫", DashboardPage, "Overview"),
        ("Live Monitoring", "◉", LiveMonitoringPage, "Live Monitoring"),
        ("Security Events", "≡", SecurityEventsPage, "System Logs  ·  Security Events"),
        ("Threat Detection", "◇", ThreatDetectionPage, "Threat Detection"),
        ("Alerts Center", "!", AlertsCenterPage, "Security Alerts  ·  Alerts Center"),
        ("System Monitor", "▤", SystemMonitorPage, "System Monitor"),
        ("Simulation Center", "▷", SimulationCenterPage, "Simulation Center"),
        ("Analytics & Reports", "▥", AnalyticsReportsPage, "Analytics  ·  Analytics & Reports"),
        ("Settings", "⚙", SettingsPage, "Settings"),
    )
    nav_buttons: dict[str, tuple[Any, Any, str, str]] = {}
    sidebar_collapsed = False
    status_text = ctk.CTkLabel(
        sidebar, text="SAFE LOCAL MONITORING\nReal collection starts only when requested.",
        text_color=COLORS["muted"], font=ctk.CTkFont(family=FONT_FAMILY, size=9), anchor="w",
        justify="left", wraplength=190,
    )
    status_text.grid(row=14, column=0, sticky="ew", padx=16, pady=(10, 16))

    def toggle_sidebar(force: bool | None = None) -> None:
        nonlocal sidebar_collapsed
        sidebar_collapsed = not sidebar_collapsed if force is None else force
        sidebar.configure(width=70 if sidebar_collapsed else 232)
        brand_mark.configure(text="ID")
        brand_name.configure(text="ID" if sidebar_collapsed else "INTRUSION\nDETECTION")
        if sidebar_collapsed:
            brand_subtitle.grid_remove()
            sidebar_toggle.configure(text="Expand  ›", anchor="center")
            status_text.configure(text="SAFE\nMODE", anchor="center", justify="center", wraplength=55)
        else:
            brand_subtitle.grid()
            sidebar_toggle.configure(text="Collapse sidebar  ‹", anchor="w")
            status_text.configure(
                text="SAFE LOCAL MONITORING\nReal collection starts only when requested.",
                anchor="w", justify="left", wraplength=190,
            )
        for page_name, (button, _rail, glyph, nav_label) in nav_buttons.items():
            button.configure(text=glyph if sidebar_collapsed else f"{glyph}    {nav_label}", anchor="center" if sidebar_collapsed else "w")
            button.grid_configure(padx=5 if sidebar_collapsed else 8)

    def show_status(message: str, *, is_error: bool = False) -> None:
        status_text.configure(
            text=message[:180], text_color=COLORS["red"] if is_error else COLORS["muted"]
        )

    def navigate(key: str) -> None:
        nonlocal active_page
        active_page = key
        for page_name, page in pages.items():
            page.grid_remove()
            button, rail, _glyph, _nav_label = nav_buttons[page_name]
            button.configure(
                fg_color=COLORS["selection"] if page_name == key else "transparent",
                text_color=COLORS["text"] if page_name == key else COLORS["muted"],
            )
            rail.configure(fg_color=COLORS["green"] if page_name == key else "transparent")
        pages[key].grid(row=0, column=0, sticky="nsew")
        heading.configure(text=pages[key].page_title)
        try:
            pages[key].refresh()
        except Exception:
            logger.exception("GUI page refresh failed: %s", key)
            show_status(f"{key} could not be refreshed; see logs.", is_error=True)

    for index, (name, glyph, page_type, nav_label) in enumerate(page_types, start=4):
        item = ctk.CTkFrame(sidebar, fg_color="transparent")
        item.grid(row=index, column=0, sticky="ew", padx=8, pady=2)
        item.grid_columnconfigure(1, weight=1)
        rail = ctk.CTkFrame(item, width=3, height=30, corner_radius=2, fg_color="transparent")
        rail.grid(row=0, column=0, sticky="nsw", padx=(0, 4))
        button = ctk.CTkButton(
            item,
            text=f"{glyph}    {nav_label}",
            anchor="w",
            height=38,
            corner_radius=6,
            fg_color="transparent",
            hover_color=COLORS["panel_alt"],
            text_color=COLORS["muted"],
            font=ctk.CTkFont(family=FONT_FAMILY, size=11, weight="bold"),
            command=lambda k=name: navigate(k),
        )
        button.grid(row=0, column=1, sticky="ew")
        nav_buttons[name] = (button, rail, glyph, nav_label)
        page = page_type(content, controller)
        page.grid(row=0, column=0, sticky="nsew")
        page.grid_remove()
        pages[name] = page
        page.notify = lambda message, is_error=False, _fn=show_status: _fn(message, is_error=is_error)

    def update_clock() -> None:
        if window.winfo_exists():
            now = datetime.now().astimezone()
            clock_format = "%H:%M:%S" if window.winfo_width() < 1500 else "%a, %d %b  ·  %H:%M:%S"
            clock_label.configure(text=now.strftime(clock_format))
            window.after(1000, update_clock)

    def handle_resize(event: Any) -> None:
        if event.widget is window:
            if event.width < 1100 and clock_label.winfo_manager():
                clock_label.grid_remove()
            elif event.width >= 1100 and not clock_label.winfo_manager():
                clock_label.grid(row=0, column=5, sticky="e", padx=(6, 20), pady=17)

    def poll() -> None:
        nonlocal closing, status_future, next_refresh_at, next_status_at
        if closing:
            queries_stopped = all(page.queries_stopped for page in pages.values())
            status_stopped = status_future is None or status_future.done()
            if controller.shutdown_complete and queries_stopped and status_stopped:
                shutdown_query_pool(wait=True)
                window.destroy()
            else:
                shutdown_error = controller.shutdown_error
                if shutdown_error:
                    show_status(shutdown_error, is_error=True)
                window.after(150, poll)
            return
        # Drain worker output even when Live Monitoring is not the open page.
        controller.drain_live_events(limit=1000)
        for page in pages.values():
            try:
                page.poll_query()
            except Exception:
                logger.exception("A page query could not be applied.")
        messages = controller.drain_messages()
        if messages:
            last = messages[-1]
            show_status(last.text, is_error=last.is_error)
            if active_page == "Alerts Center":
                pages[active_page].refresh()
        try:
            mode = controller.current_mode
            mode_kind = "simulated" if "SIMULATION" in mode else "real" if "REAL" in mode else "neutral"
            mode_badge.configure(
                text=mode.upper(),
                fg_color=COLORS["blue_bg"] if mode_kind in {"simulated", "real"} else COLORS["panel_alt"],
                text_color=COLORS["blue"] if mode_kind in {"simulated", "real"} else COLORS["muted"],
            )
            statuses = controller.collectors_status()
            active = sum(bool(item.get("running")) for item in statuses if item.get("name") != "simulation")
            unavailable = sum(str(item.get("status")) in {"PERMISSION_DENIED", "UNSUPPORTED", "ERROR"} for item in statuses if item.get("name") != "simulation")
            collectors_badge.configure(
                text=f"{active} COLLECTORS ACTIVE" if active else f"{unavailable} SOURCES UNAVAILABLE" if unavailable else "COLLECTORS STOPPED",
                fg_color=COLORS["green_bg"] if active else COLORS["yellow_bg"] if unavailable else COLORS["panel_alt"],
                text_color=COLORS["green"] if active else COLORS["yellow"] if unavailable else COLORS["muted"],
            )
            if status_future is not None and status_future.done():
                completed_status = status_future
                status_future = None
                next_status_at = time.monotonic() + 5.0
                overview = completed_status.result()
                new_alerts = int(overview["new_alerts"])
                alert_badge.configure(
                    text=f"{new_alerts} NEW ALERT" + ("S" if new_alerts != 1 else ""),
                    fg_color=COLORS["red_bg"] if new_alerts else COLORS["panel_alt"],
                    text_color=COLORS["red"] if new_alerts else COLORS["muted"],
                )
                data_badge.configure(text="LOCAL DATA READY", fg_color=COLORS["green_bg"], text_color=COLORS["green"])
            now = time.monotonic()
            if status_future is None and now >= next_status_at:
                status_future = submit_query(controller.overview, hours=24)
            if active_page is not None and now >= next_refresh_at:
                pages[active_page].refresh()
                next_refresh_at = now + 3.0
        except Exception as exc:
            logger.exception("Dashboard status refresh failed.")
            data_badge.configure(text="LOCAL DATA UNAVAILABLE", fg_color=COLORS["red_bg"], text_color=COLORS["red"])
            show_status(f"Dashboard update unavailable: {exc}", is_error=True)
        window.after(350, poll)

    def request_close() -> None:
        nonlocal closing
        if closing:
            return
        closing = True
        show_status("Stopping collectors safely…")
        if status_future is not None:
            status_future.cancel()
        for page in pages.values():
            page.cancel_queries()
        controller.shutdown()
        poll()

    window.protocol("WM_DELETE_WINDOW", request_close)
    window.bind("<Configure>", handle_resize, add="+")
    navigate("Overview")
    update_clock()
    window.after(150, poll)
    window.mainloop()


def _install_ctk_resize_guard() -> None:
    """Ignore late Configure events after CustomTkinter has released a frame canvas."""
    from customtkinter.windows.widgets.core_widget_classes.ctk_base_class import CTkBaseClass

    if getattr(CTkBaseClass, "_os_sentinel_resize_guard", False):
        return
    original = CTkBaseClass._update_dimensions_event

    def guarded_update(self: Any, event: Any) -> None:
        canvas = getattr(self, "_canvas", None)
        if canvas is None:
            return
        try:
            if not canvas.winfo_exists():
                return
        except (AttributeError, tk.TclError):
            return
        original(self, event)

    CTkBaseClass._update_dimensions_event = guarded_update
    CTkBaseClass._os_sentinel_resize_guard = True

