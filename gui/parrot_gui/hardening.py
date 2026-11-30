"""Read-only hardening recommendations and selected safe actions."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .firewall import FirewallController


def _run(command: list[str], timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)


def _read(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def collect_recommendations() -> list[dict[str, Any]]:
    recommendations: list[dict[str, Any]] = []
    try:
        simulation = _run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], 60)
        security = [line for line in simulation.stdout.splitlines() if line.startswith("Inst ") and re.search(r"\(([^)]*security[^)]*)\)", line, re.IGNORECASE)]
        if security:
            recommendations.append({
                "id": "updates", "severity": "HIGH", "title": "Install security updates",
                "description": f"{len(security)} security package update(s) are available.",
                "command": "sudo apt update && sudo apt upgrade", "action": "install_updates",
            })
    except (OSError, subprocess.TimeoutExpired):
        pass
    if Path("/var/run/reboot-required").exists() or Path("/run/reboot-required").exists():
        recommendations.append({"id": "reboot", "severity": "HIGH", "title": "Reboot to apply updates", "description": "The system has flagged a required reboot.", "command": "sudo reboot", "action": ""})
    try:
        ufw = _run(["systemctl", "is-active", "ufw"], 5)
        if ufw.stdout.strip() != "active":
            recommendations.append({"id": "firewall", "severity": "MEDIUM", "title": "Enable host firewall", "description": "UFW is not active.", "command": "sudo ufw enable", "action": "enable_firewall"})
    except (OSError, subprocess.TimeoutExpired):
        pass
    auto = False
    for path in Path("/etc/apt/apt.conf.d").glob("*") if Path("/etc/apt/apt.conf.d").is_dir() else []:
        content = _read(str(path))
        if re.search(r'APT::Periodic::Unattended-Upgrade\s+"?1"?', content):
            auto = True
    if not auto:
        recommendations.append({"id": "auto-upgrades", "severity": "MEDIUM", "title": "Enable automatic security upgrades", "description": "Unattended upgrades are not configured.", "command": "sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades", "action": ""})
    ssh = _read("/etc/ssh/sshd_config")
    if re.search(r"^\s*PermitRootLogin\s+yes", ssh, re.MULTILINE | re.IGNORECASE):
        recommendations.append({"id": "ssh-root", "severity": "HIGH", "title": "Disable SSH root login", "description": "SSH permits direct root login.", "command": "sudo sed -i 's/^PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config && sudo systemctl reload ssh", "action": ""})
    if re.search(r"^\s*PasswordAuthentication\s+yes", ssh, re.MULTILINE | re.IGNORECASE):
        recommendations.append({"id": "ssh-password", "severity": "MEDIUM", "title": "Prefer SSH key authentication", "description": "SSH password authentication is enabled.", "command": "sudo sed -i 's/^PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config && sudo systemctl reload ssh", "action": ""})
    return recommendations


def apply_action(action: str) -> dict[str, Any]:
    if action == "enable_firewall":
        return FirewallController().enable()
    if action == "install_updates":
        if not shutil.which("pkexec"):
            raise RuntimeError("pkexec is required to install updates from the GUI")
        outputs = []
        for command in (["pkexec", "apt-get", "update"], ["pkexec", "apt-get", "-y", "upgrade"]):
            completed = _run(command, 600)
            outputs.append({"command": command, "returncode": completed.returncode, "stdout": completed.stdout, "stderr": completed.stderr})
            if completed.returncode != 0:
                raise RuntimeError(completed.stderr.strip() or completed.stdout.strip() or "Update failed")
        return {"returncode": 0, "stdout": "Updates installed", "outputs": outputs}
    raise RuntimeError("This action must be run manually after review")
