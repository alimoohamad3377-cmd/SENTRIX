"""Base page frame shared by all dashboard pages."""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
import threading
from typing import Any

import customtkinter as ctk

from gui.components import COLORS, FONT_FAMILY

_QUERY_POOL_LOCK = threading.Lock()
_QUERY_POOL: ThreadPoolExecutor | None = None


def submit_query(loader: Any, *args: Any, **kwargs: Any) -> Future[Any]:
    """Submit a service read, recreating the shared pool after a window closes."""
    global _QUERY_POOL
    with _QUERY_POOL_LOCK:
        if _QUERY_POOL is None:
            _QUERY_POOL = ThreadPoolExecutor(
                max_workers=4, thread_name_prefix="OSSentinelGUIQuery"
            )
        return _QUERY_POOL.submit(loader, *args, **kwargs)


def shutdown_query_pool(*, wait: bool = True) -> None:
    """Stop the GUI query workers after active page futures have completed."""
    global _QUERY_POOL
    with _QUERY_POOL_LOCK:
        pool = _QUERY_POOL
        _QUERY_POOL = None
    if pool is not None:
        pool.shutdown(wait=wait, cancel_futures=True)


class BasePage(ctk.CTkScrollableFrame):
    page_title = "Page"
    page_subtitle = ""

    def __init__(self, master: Any, controller: Any) -> None:
        super().__init__(
            master,
            fg_color=COLORS["background"],
            scrollbar_button_color=COLORS["panel_alt"],
            scrollbar_button_hover_color=COLORS["border"],
        )
        self.controller = controller
        self._query_future: Future[Any] | None = None
        self._query_callbacks: tuple[Any, Any] | None = None
        self._queued_query: tuple[Any, Any, Any] | None = None
        self.grid_columnconfigure(0, weight=1)
        self.title_label = ctk.CTkLabel(
            self,
            text=self.page_title,
            text_color=COLORS["text"],
            font=ctk.CTkFont(family=FONT_FAMILY, size=21, weight="bold"),
            anchor="w",
        )
        self.title_label.grid(row=0, column=0, sticky="ew", padx=22, pady=(20, 2))
        if self.page_subtitle:
            ctk.CTkLabel(
                self,
                text=self.page_subtitle,
                text_color=COLORS["muted"],
            font=ctk.CTkFont(family=FONT_FAMILY, size=10),
                anchor="w",
            ).grid(row=1, column=0, sticky="ew", padx=22, pady=(0, 16))

    def refresh(self) -> None:
        """Refresh page data from services. Subclasses implement as needed."""
        return

    def notify(self, text: str, *, is_error: bool = False) -> None:
        """Show a short page-local status message."""
        return

    def run_query(self, loader: Any, on_success: Any, on_error: Any = None) -> bool:
        """Run service/database reads away from Tk and apply them during polling."""
        if self._query_future is not None and not self._query_future.done():
            self._queued_query = (loader, on_success, on_error)
            return False
        self._query_future = submit_query(loader)
        self._query_callbacks = (on_success, on_error)
        return True

    @property
    def queries_stopped(self) -> bool:
        """Whether this page has no database read still running in the pool."""
        return self._query_future is None or self._query_future.done()

    def cancel_queries(self) -> None:
        """Discard queued page refreshes and cancel a read if it has not started."""
        self._queued_query = None
        if self._query_future is not None:
            self._query_future.cancel()

    def poll_query(self) -> None:
        """Finish a background read on the Tk thread; called by the window poller."""
        future = self._query_future
        if future is None or not future.done():
            return
        callbacks = self._query_callbacks
        self._query_future = None
        self._query_callbacks = None
        try:
            result = future.result()
        except Exception as exc:
            try:
                if callbacks and callbacks[1]:
                    callbacks[1](exc)
            finally:
                self._start_queued_query()
        else:
            try:
                if callbacks:
                    callbacks[0](result)
            finally:
                self._start_queued_query()

    def _start_queued_query(self) -> None:
        queued = self._queued_query
        self._queued_query = None
        if queued is not None:
            self.run_query(*queued)
