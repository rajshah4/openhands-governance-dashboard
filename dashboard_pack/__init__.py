"""OpenHands dashboard-pack adapter services."""

from .automation_adapter import AutomationAdapter, AutomationAdapterError
from .config import DashboardConfig

__all__ = ["AutomationAdapter", "AutomationAdapterError", "DashboardConfig"]
