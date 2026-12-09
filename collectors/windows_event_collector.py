"""Optional, read-only Windows Security event-log collector."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterable
from datetime import datetime
import importlib
import ipaddress
import platform as platform_module
import sys
import xml.etree.ElementTree as ET

from collectors.base_collector import BaseCollector, CollectorStatus
from core.event_schema import (
    EventCategory,
    EventSource,
    EventStatus,
    EventType,
    NormalizedEvent,
    SourceType,
)

_SECURITY_QUERY = '*[System[(EventID=4624 or EventID=4625)]]'
_MAX_BATCH_SIZE = 1000
_MAX_SEEN_RECORDS = 10000


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(parent: ET.Element | None, wanted: str) -> ET.Element | None:
    if parent is None:
        return None
    return next((item for item in parent if _local_name(item.tag) == wanted), None)


def _text(parent: ET.Element | None, wanted: str) -> str | None:
    element = _child(parent, wanted)
    if element is None or element.text is None:
        return None
    value = element.text.strip()
    return value or None


def _usable_value(value: str | None) -> str | None:
    if value is None or value.strip() in {"", "-"}:
        return None
    return value.strip()


def parse_windows_security_event_xml(payload: str) -> NormalizedEvent | None:
    """Normalize only allow-listed fields from a Security event XML record.

    Raw XML and unrelated EventData are never retained. Returns None for an
    unsupported event ID or a record without a valid timezone-aware timestamp.
    """
    if not isinstance(payload, str) or not payload:
        return None
    try:
        root = ET.fromstring(payload)
    except ET.ParseError:
        return None

    system = _child(root, "System")
    try:
        event_id = int(_text(system, "EventID") or "")
    except ValueError:
        return None
    if event_id not in {4624, 4625}:
        return None

    time_created = _child(system, "TimeCreated")
    timestamp_text = (
        time_created.attrib.get("SystemTime") if time_created is not None else None
    )
    if not timestamp_text:
        return None
    try:
        timestamp = datetime.fromisoformat(
            timestamp_text[:-1] + "+00:00"
            if timestamp_text.endswith(("Z", "z"))
            else timestamp_text
        )
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            return None
    except ValueError:
        return None

    event_data = _child(root, "EventData")
    allowed = {
        "TargetUserName",
        "SubjectUserName",
        "LogonType",
        "IpAddress",
    }
    values: dict[str, str] = {}
    if event_data is not None:
        for item in event_data:
            if _local_name(item.tag) != "Data":
                continue
            field_name = item.attrib.get("Name", "")
            if field_name in allowed and item.text is not None:
                values[field_name] = item.text.strip()

    username = _usable_value(
        values.get("TargetUserName") or values.get("SubjectUserName")
    )
    source_ip = None
    candidate_ip = _usable_value(values.get("IpAddress"))
    if candidate_ip is not None:
        try:
            parsed_ip = ipaddress.ip_address(candidate_ip)
            if not parsed_ip.is_unspecified:
                source_ip = str(parsed_ip)
        except ValueError:
            pass

    logon_type: int | None = None
    raw_logon_type = _usable_value(values.get("LogonType"))
    if raw_logon_type is not None:
        try:
            logon_type = int(raw_logon_type, 0 if raw_logon_type.lower().startswith("0x") else 10)
        except ValueError:
            logon_type = None

    record_id = _usable_value(_text(system, "EventRecordID"))
    hostname = _usable_value(_text(system, "Computer"))
    successful = event_id == 4624
    metadata: dict[str, object] = {
        "windows_event_id": event_id,
        "collection_source": "Windows Security Log",
    }
    if logon_type is not None:
        metadata["logon_type"] = logon_type
    if record_id is not None:
        metadata["source_record_id"] = record_id

    return NormalizedEvent(
        event_type=EventType.LOGIN_SUCCESS if successful else EventType.LOGIN_FAILURE,
        category=EventCategory.AUTHENTICATION,
        source=EventSource.WINDOWS_SECURITY_LOG,
        source_type=SourceType.REAL,
        timestamp=timestamp,
        hostname=hostname,
        username=username,
        source_ip=source_ip,
        status=EventStatus.SUCCESS if successful else EventStatus.FAILURE,
        description=(
            f"Windows Security event {event_id}: "
            f"{'successful' if successful else 'failed'} logon."
        ),
        metadata=metadata,
    )


class WindowsEventCollector(BaseCollector):
    """Poll only Security events 4624/4625 using pywin32's read-only Evt APIs."""

    def __init__(
        self,
        *,
        interval_seconds: float = 5.0,
        batch_size: int = 128,
        event_api: object | None = None,
        platform_name: str | None = None,
    ) -> None:
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or not 1 <= batch_size <= _MAX_BATCH_SIZE:
            raise ValueError(f"batch_size must be between 1 and {_MAX_BATCH_SIZE}.")
        super().__init__("windows_security_log", interval_seconds=interval_seconds)
        self._api = event_api
        self._platform_name = sys.platform if platform_name is None else platform_name
        self._batch_size = batch_size
        self._seen: OrderedDict[str, None] = OrderedDict()

    def _preflight(self) -> tuple[CollectorStatus, str] | None:
        if self._platform_name != "win32":
            return (
                CollectorStatus.UNSUPPORTED,
                "Windows Security Log collection is available only on Windows.",
            )
        if self._api is None:
            try:
                self._api = importlib.import_module("win32evtlog")
            except (ImportError, OSError):
                return (
                    CollectorStatus.UNSUPPORTED,
                    "pywin32 is unavailable. Install a compatible Windows build to enable this collector.",
                )
        required = ("EvtQuery", "EvtNext", "EvtRender", "EvtRenderEventXml")
        if any(not hasattr(self._api, item) for item in required):
            return (
                CollectorStatus.UNSUPPORTED,
                "The installed pywin32 build does not expose the required Event Log APIs.",
            )
        return None

    def _collect(self) -> Iterable[NormalizedEvent]:
        api = self._api
        if api is None:
            return ()
        query_flags = api.EvtQueryChannelPath | api.EvtQueryReverseDirection
        query_handle = api.EvtQuery("Security", query_flags, _SECURITY_QUERY)
        event_handles: tuple[object, ...] = ()
        result: list[NormalizedEvent] = []
        try:
            event_handles = tuple(api.EvtNext(query_handle, self._batch_size, 0))
            for handle in event_handles:
                try:
                    xml_payload = api.EvtRender(handle, api.EvtRenderEventXml)
                    event = parse_windows_security_event_xml(xml_payload)
                    if event is None:
                        continue
                    fingerprint = self._fingerprint(event)
                    if fingerprint in self._seen:
                        continue
                    self._seen[fingerprint] = None
                    while len(self._seen) > _MAX_SEEN_RECORDS:
                        self._seen.popitem(last=False)
                    result.append(event)
                except Exception as exc:
                    if self._is_permission_denied(exc):
                        raise
                    # Do not log payloads, localized messages, or account details.
                    import logging

                    logging.getLogger("os_sentinel.collectors.windows").warning(
                        "A Windows event could not be normalized (%s).",
                        type(exc).__name__,
                    )
        finally:
            close = getattr(api, "EvtClose", None)
            if callable(close):
                for handle in event_handles:
                    try:
                        close(handle)
                    except Exception:
                        pass
                try:
                    close(query_handle)
                except Exception:
                    pass
        return tuple(reversed(result))

    def _fingerprint(self, event: NormalizedEvent) -> str:
        record_id = event.metadata.get("source_record_id")
        if record_id is not None:
            return f"{event.metadata.get('windows_event_id')}:{record_id}"
        return "|".join(
            (
                str(event.metadata.get("windows_event_id")),
                event.timestamp.isoformat(),
                event.username or "",
                event.source_ip or "",
                event.hostname or "",
                str(event.metadata.get("logon_type", "")),
            )
        )

    def _is_permission_denied(self, exc: Exception) -> bool:
        codes: list[int] = []
        winerror = getattr(exc, "winerror", None)
        if isinstance(winerror, int):
            codes.append(winerror)
        for item in getattr(exc, "args", ()):
            if isinstance(item, int):
                codes.append(item)
        message = " ".join(
            item for item in getattr(exc, "args", ()) if isinstance(item, str)
        ).casefold()
        return any(code in {5, 1314} for code in codes) or any(
            term in message
            for term in (
                "access is denied",
                "access denied",
                "not have required privilege",
            )
        )

    def _classify_exception(
        self, exc: Exception
    ) -> tuple[CollectorStatus, str]:
        if self._is_permission_denied(exc):
            return (
                CollectorStatus.PERMISSION_DENIED,
                "Reading the Windows Security log was denied. Use an account with permission to read this log; OS Sentinel will not request elevation or change Windows policy.",
            )
        return CollectorStatus.ERROR, "Windows Security Log collection failed; see operational logs."
