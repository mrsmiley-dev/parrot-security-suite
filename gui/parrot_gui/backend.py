"""Subprocess integration with the existing Parrot CLI tools."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class ToolError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class ToolSpec:
    key: str
    directory: str
    module: str
    title: str
    description: str


TOOLS: dict[str, ToolSpec] = {
    "vulnerability": ToolSpec(
        "vulnerability",
        "parrot-vulnerability-scanner",
        "parrot_scanner",
        "Vulnerability Scanner",
        "Web/TLS checks, dependency audits, and local system checks.",
    ),
    "password": ToolSpec(
        "password",
        "parrot-password-strength-analyzer",
        "parrot_password",
        "Password Analyzer",
        "Local password strength analysis and secure generation.",
    ),
    "network": ToolSpec(
        "network",
        "parrot-network-traffic-monitor",
        "parrot_network",
        "Network Monitor",
        "Read-only interface rates, connections, listeners, and alerts.",
    ),
    "fim": ToolSpec(
        "fim",
        "parrot-file-integrity-monitor",
        "parrot_fim",
        "File Integrity Monitor",
        "Baseline hashing and file change detection.",
    ),
}


def projects_root() -> Path:
    override = os.environ.get("PARROT_PROJECTS_ROOT")
    if override:
        return Path(override).expanduser().resolve()
    current = Path(__file__).resolve()
    for parent in current.parents:
        if (parent / "suite.json").exists():
            return parent
    return current.parents[2]


def tool_directory(key: str) -> Path:
    root = projects_root()
    name = TOOLS[key].directory
    monorepo_path = root / "tools" / name
    if monorepo_path.is_dir():
        return monorepo_path
    return root / name


def run_tool(
    key: str,
    arguments: list[str],
    *,
    input_text: str | None = None,
    timeout: float = 180.0,
) -> subprocess.CompletedProcess[str]:
    directory = tool_directory(key)
    if not directory.is_dir():
        raise ToolError(f"Tool directory not found: {directory}")
    command = [sys.executable, "-m", TOOLS[key].module, *arguments]
    try:
        return subprocess.run(
            command,
            cwd=directory,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"{TOOLS[key].title} timed out after {timeout:g}s") from exc
    except OSError as exc:
        raise ToolError(f"Could not launch {TOOLS[key].title}: {exc}") from exc


def run_json(
    key: str,
    arguments: list[str],
    *,
    input_text: str | None = None,
    timeout: float = 180.0,
) -> Any:
    completed = run_tool(key, arguments, input_text=input_text, timeout=timeout)
    if completed.returncode not in {0, 1}:
        message = completed.stderr.strip() or completed.stdout.strip() or f"exit code {completed.returncode}"
        raise ToolError(message)
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise ToolError(f"{TOOLS[key].title} returned invalid JSON: {exc}") from exc


def vulnerability_web_args(url: str, *, deep: bool = False, allow_remote: bool = False) -> list[str]:
    args = ["web", url, "--format", "json"]
    if deep:
        args.append("--deep")
    if allow_remote:
        args.append("--allow-remote")
    return args


def vulnerability_deps_args(path: str) -> list[str]:
    return ["deps", path, "--format", "json"]


def vulnerability_system_args(*, skip_packages: bool = True) -> list[str]:
    args = ["system", "--format", "json"]
    if skip_packages:
        args.append("--skip-packages")
    return args


def password_analyze_args(*, min_length: int = 12, avoid_terms: list[str] | None = None) -> list[str]:
    args = ["analyze", "--stdin", "--format", "json", "--min-length", str(min_length)]
    for term in avoid_terms or []:
        args.extend(["--avoid", term])
    return args


def password_generate_args(
    *,
    mode: str = "passphrase",
    words: int = 6,
    length: int = 20,
    count: int = 1,
) -> list[str]:
    args = ["generate", "--mode", mode, "--count", str(count), "--format", "json"]
    if mode == "passphrase":
        args.extend(["--words", str(words)])
    else:
        args.extend(["--length", str(length)])
    return args


def network_snapshot_args(*, no_process: bool = False) -> list[str]:
    args = ["snapshot", "--format", "json"]
    if no_process:
        args.append("--no-process")
    return args


def fim_init_args(paths: list[str], database: str, *, force: bool = False) -> list[str]:
    args = ["init", *paths, "--database", database, "--format", "json"]
    if force:
        args.append("--force")
    return args


def fim_check_args(database: str) -> list[str]:
    return ["check", "--database", database, "--format", "json"]


def fim_update_args(database: str) -> list[str]:
    return ["update", "--database", database, "--format", "json"]


def fim_status_args(database: str) -> list[str]:
    return ["status", "--database", database, "--format", "json"]
