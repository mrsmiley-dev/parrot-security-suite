"""Safe UFW firewall control backend for the GUI.

Write operations are explicit and intended to be confirmed by the UI.
Privileged commands use pkexec when available, otherwise sudo.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


class FirewallError(RuntimeError):
    pass


@dataclass(slots=True)
class FirewallRule:
    number: int
    to: str
    action: str
    source: str
    raw: str

    def to_dict(self) -> dict[str, Any]:
        return {"number": self.number, "to": self.to, "action": self.action, "source": self.source, "raw": self.raw}


def privileged_prefix() -> list[str]:
    if shutil.which("pkexec"):
        return ["pkexec"]
    if shutil.which("sudo"):
        return ["sudo"]
    raise FirewallError("No privilege escalation tool found (pkexec or sudo required).")


def default_runner(command: list[str], timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise FirewallError(f"Command timed out: {' '.join(command)}") from exc
    except OSError as exc:
        raise FirewallError(f"Could not run command: {exc}") from exc


def parse_verbose(output: str) -> dict[str, Any]:
    status = "unknown"
    logging = "unknown"
    defaults: dict[str, str] = {}
    match = re.search(r"^Status:\s*(\w+)", output, re.MULTILINE)
    if match:
        status = match.group(1)
    match = re.search(r"^Logging:\s*(.+)$", output, re.MULTILINE)
    if match:
        logging = match.group(1).strip()
    match = re.search(r"^Default:\s*(.+)$", output, re.MULTILINE)
    if match:
        for part in match.group(1).split(","):
            item = part.strip()
            policy_match = re.match(r"(\w+)\s*\((\w+)\)", item)
            if policy_match:
                defaults[policy_match.group(2)] = policy_match.group(1)
    return {"status": status, "logging": logging, "defaults": defaults}


def parse_numbered(output: str) -> list[FirewallRule]:
    rules: list[FirewallRule] = []
    for line in output.splitlines():
        match = re.match(r"^\[\s*(\d+)\]\s+(.*)$", line.strip())
        if not match:
            continue
        number = int(match.group(1))
        remainder = match.group(2)
        parts = re.split(r"\s{2,}", remainder.strip())
        if len(parts) >= 3:
            to, action, source = parts[0], parts[1], parts[2]
        elif len(parts) == 2:
            to, action, source = parts[0], parts[1], ""
        else:
            to, action, source = remainder, "", ""
        rules.append(FirewallRule(number, to, action, source, line.strip()))
    return rules


def build_rule_args(
    action: str,
    *,
    port: str = "",
    protocol: str = "both",
    direction: str = "",
    source: str = "",
    destination: str = "",
    interface: str = "",
) -> list[str]:
    if action not in {"allow", "deny", "limit", "reject"}:
        raise FirewallError("Action must be allow, deny, limit, or reject.")
    if not port and not source and not destination:
        raise FirewallError("Provide a port, source, or destination.")
    args = [action]
    if direction:
        if direction not in {"in", "out"}:
            raise FirewallError("Direction must be in or out.")
        args.append(direction)
    if interface:
        args.extend(["on", interface])
    if source:
        args.extend(["from", source])
    if destination:
        args.extend(["to", destination])
    elif port:
        args.extend(["to", "any"])
    if port:
        if not re.fullmatch(r"\d+(?:[-:]\d+)?", port):
            raise FirewallError("Port must be a number or range such as 80 or 8000:8100.")
        args.extend(["port", port])
    if protocol and protocol != "both":
        if protocol not in {"tcp", "udp"}:
            raise FirewallError("Protocol must be tcp, udp, or both.")
        args.extend(["proto", protocol])
    return args


class FirewallController:
    def __init__(self, runner: Callable[[list[str], float], subprocess.CompletedProcess[str]] | None = None) -> None:
        self.runner = runner or default_runner

    def _ufw(self, arguments: list[str], *, privileged: bool = True, timeout: float = 60.0) -> dict[str, Any]:
        if not shutil.which("ufw"):
            raise FirewallError("UFW is not installed.")
        command = ([*privileged_prefix(), "ufw", *arguments] if privileged else ["ufw", *arguments])
        completed = self.runner(command, timeout)
        return {"command": command, "returncode": completed.returncode, "stdout": completed.stdout, "stderr": completed.stderr}

    def status(self) -> dict[str, Any]:
        verbose = self._ufw(["status", "verbose"])
        numbered = self._ufw(["status", "numbered"])
        if verbose["returncode"] != 0:
            raise FirewallError(verbose["stderr"].strip() or verbose["stdout"].strip() or "Could not read UFW status.")
        parsed = parse_verbose(verbose["stdout"])
        rules = parse_numbered(numbered["stdout"]) if numbered["returncode"] == 0 else []
        return {
            "backend": "ufw",
            "active": parsed["status"] == "active",
            "status": parsed["status"],
            "logging": parsed["logging"],
            "defaults": parsed["defaults"],
            "rules": [rule.to_dict() for rule in rules],
            "raw": verbose["stdout"] + "\n" + numbered["stdout"],
        }

    def backup(self, directory: str | Path = ".") -> str:
        target = Path(directory).expanduser().resolve()
        target.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = target / f"ufw-backup-{stamp}.txt"
        sections = [f"# UFW backup {stamp}", ""]
        for arguments in (["status", "verbose"], ["status", "numbered"]):
            result = self._ufw(arguments)
            sections.append(f"## ufw {' '.join(arguments)}")
            sections.append(result["stdout"] or result["stderr"])
            sections.append("")
        if shutil.which("iptables-save"):
            result = self.runner([*privileged_prefix(), "iptables-save"], 60.0)
            sections.append("## iptables-save")
            sections.append(result.stdout or result.stderr)
        path.write_text("\n".join(sections), encoding="utf-8")
        return str(path)

    def enable(self) -> dict[str, Any]:
        return self._ufw(["--force", "enable"])

    def disable(self) -> dict[str, Any]:
        return self._ufw(["disable"])

    def reload(self) -> dict[str, Any]:
        return self._ufw(["reload"])

    def reset(self) -> dict[str, Any]:
        return self._ufw(["--force", "reset"])

    def set_default(self, policy: str, direction: str) -> dict[str, Any]:
        if policy not in {"allow", "deny", "reject"}:
            raise FirewallError("Policy must be allow, deny, or reject.")
        if direction not in {"incoming", "outgoing", "routed"}:
            raise FirewallError("Direction must be incoming, outgoing, or routed.")
        return self._ufw(["default", policy, direction])

    def set_logging(self, level: str) -> dict[str, Any]:
        if level not in {"off", "on", "low", "medium", "high", "full"}:
            raise FirewallError("Logging level is invalid.")
        return self._ufw(["logging", level])

    def add_rule(self, arguments: list[str]) -> dict[str, Any]:
        return self._ufw(arguments)

    def delete_rule(self, number: int) -> dict[str, Any]:
        if number < 1:
            raise FirewallError("Rule number must be positive.")
        return self._ufw(["--force", "delete", str(number)])


def ssh_lockout_warning(status: dict[str, Any]) -> str | None:
    if not os.environ.get("SSH_CONNECTION"):
        return None
    for rule in status.get("rules", []):
        if "22" in rule.get("to", "") and "ALLOW" in rule.get("action", ""):
            return None
    return "You appear to be connected over SSH, and no explicit SSH allow rule was detected. Enabling a restrictive firewall may disconnect this session."
