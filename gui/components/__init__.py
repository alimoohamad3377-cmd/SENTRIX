"""Reusable CustomTkinter dashboard components."""

from .analytics_chart import AnalyticsChart, matplotlib_available
from .widgets import BarChart, COLORS, FONT_FAMILY, DataTable, DetailDialog, MetricCard, SectionPanel, StatusBadge, configure_table_style

__all__ = [
    "BarChart",
    "AnalyticsChart",
    "COLORS",
    "FONT_FAMILY",
    "DataTable",
    "DetailDialog",
    "MetricCard",
    "SectionPanel",
    "StatusBadge",
    "configure_table_style",
    "matplotlib_available",
]

