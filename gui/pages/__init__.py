"""CustomTkinter page implementations for OS Sentinel."""

from .alerts import AlertsCenterPage
from .dashboard import DashboardPage
from .detection import ThreatDetectionPage
from .events import SecurityEventsPage
from .monitoring import LiveMonitoringPage
from .reports import AnalyticsReportsPage
from .settings import SettingsPage
from .simulation import SimulationCenterPage
from .system import SystemMonitorPage

__all__ = [
    "AlertsCenterPage",
    "AnalyticsReportsPage",
    "DashboardPage",
    "LiveMonitoringPage",
    "SecurityEventsPage",
    "SettingsPage",
    "SimulationCenterPage",
    "SystemMonitorPage",
    "ThreatDetectionPage",
]
