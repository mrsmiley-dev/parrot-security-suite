"""UI strings."""

from __future__ import annotations

STRINGS = {
    "dashboard": "Dashboard", "vulnerability": "Vulnerability Scanner", "password": "Password Analyzer",
    "network": "Network Monitor", "fim": "File Integrity", "firewall": "Firewall Control",
    "history": "Scan History", "schedules": "Scheduled Scans", "settings": "Settings", "about": "About",
    "hardening": "Hardening Wizard", "reports": "Reports", "refresh": "Refresh", "open_tool": "Open tool",
    "save": "Save settings", "reset": "Reset defaults",
    "system_overview": "System Overview", "security_posture": "Security posture", "system_details": "System details",
    "recent_activity": "Recent activity", "quick_launch": "Quick launch", "trends": "Trends — last 7 days",
    "risk_low": "Low risk", "risk_moderate": "Moderate risk", "risk_high": "High risk", "risk_critical": "Critical risk",
    "run_system_audit": "Run system audit", "network_snapshot": "Network snapshot",
    "generate_pdf": "Generate PDF report", "copy_command": "Copy command", "run_action": "Run action",
}


def translate(key: str, language: str = "en") -> str:
    return STRINGS.get(key, key)


def is_rtl(language: str) -> bool:
    return False
