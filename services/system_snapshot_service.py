"""Read-only point-in-time CPU, memory, and process summaries."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import importlib
import math
from typing import Any


@dataclass(frozen=True, slots=True)
class SystemSnapshot:
    status: str
    message: str
    sampled_at: datetime
    cpu_percent: float | None
    memory_percent: float | None
    available_memory_bytes: int | None
    processes: tuple[dict[str, object], ...]


class SystemSnapshotService:
    """Take bounded read-only process/resource snapshots without host changes."""

    def __init__(self, *, system: object | None = None, process_limit: int = 500) -> None:
        if isinstance(process_limit, bool) or not isinstance(process_limit, int) or not 1 <= process_limit <= 5000:
            raise ValueError("process_limit must be between 1 and 5000.")
        self._system = system
        self.process_limit = process_limit

    def collect(self) -> SystemSnapshot:
        now = datetime.now(timezone.utc)
        system = self._system
        if system is None:
            try:
                system = importlib.import_module("psutil")
                self._system = system
            except (ImportError, OSError):
                return SystemSnapshot(
                    status="UNSUPPORTED",
                    message="psutil is unavailable. Install a compatible optional psutil build to view host resources.",
                    sampled_at=now,
                    cpu_percent=None,
                    memory_percent=None,
                    available_memory_bytes=None,
                    processes=(),
                )

        try:
            cpu_percent = _finite(getattr(system, "cpu_percent", lambda **_: None)(interval=None))
        except (AttributeError, OSError, NotImplementedError):
            cpu_percent = None
        memory_percent = None
        available_memory = None
        try:
            memory = system.virtual_memory()  # type: ignore[attr-defined]
            memory_percent = _finite(getattr(memory, "percent", None))
            available = getattr(memory, "available", None)
            if isinstance(available, int) and not isinstance(available, bool) and available >= 0:
                available_memory = available
        except (AttributeError, OSError, NotImplementedError):
            pass

        processes: list[dict[str, object]] = []
        access_denied = _exception_type(system, "AccessDenied")
        gone_types = tuple(
            item for item in (_exception_type(system, "NoSuchProcess"), _exception_type(system, "ZombieProcess"))
            if item is not None
        )
        exception_types = tuple(item for item in (access_denied, *gone_types) if item is not None)
        try:
            iterator = system.process_iter(  # type: ignore[attr-defined]
                attrs=["pid", "name", "username", "cpu_percent", "memory_percent"]
            )
            for index, process in enumerate(iterator):
                if index >= self.process_limit:
                    break
                try:
                    info = getattr(process, "info", {}) or {}
                    pid = info.get("pid", getattr(process, "pid", None))
                    if isinstance(pid, bool) or not isinstance(pid, int) or pid < 1:
                        continue
                    name = info.get("name")
                    user = info.get("username")
                    processes.append(
                        {
                            "pid": pid,
                            "name": name.strip() if isinstance(name, str) and name.strip() else None,
                            "username": user.strip() if isinstance(user, str) and user.strip() else None,
                            "cpu_percent": _finite(info.get("cpu_percent")),
                            "memory_percent": _finite(info.get("memory_percent")),
                        }
                    )
                except exception_types:
                    continue
                except (AttributeError, OSError, ValueError):
                    continue
        except (AttributeError, OSError, NotImplementedError):
            return SystemSnapshot(
                status="ERROR",
                message="The process snapshot could not be read; resource readings may still be available.",
                sampled_at=now,
                cpu_percent=cpu_percent,
                memory_percent=memory_percent,
                available_memory_bytes=available_memory,
                processes=tuple(processes),
            )
        processes.sort(
            key=lambda item: (
                item["cpu_percent"] if isinstance(item["cpu_percent"], (int, float)) else -1,
                item["memory_percent"] if isinstance(item["memory_percent"], (int, float)) else -1,
            ),
            reverse=True,
        )
        return SystemSnapshot(
            status="AVAILABLE",
            message="Read-only host snapshot.",
            sampled_at=now,
            cpu_percent=cpu_percent,
            memory_percent=memory_percent,
            available_memory_bytes=available_memory,
            processes=tuple(processes),
        )


def _finite(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    candidate = float(value)
    return candidate if math.isfinite(candidate) else None


def _exception_type(system: object, name: str) -> type[BaseException] | None:
    candidate: Any = getattr(system, name, None)
    return candidate if isinstance(candidate, type) and issubclass(candidate, BaseException) else None
