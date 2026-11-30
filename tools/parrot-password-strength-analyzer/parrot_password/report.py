"""Report rendering for password analysis and generation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .analyzer import Analysis, Severity

COLORS = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[90m",
}
RESET = "\033[0m"


def render_analysis_text(analysis: Analysis, *, color: bool = False) -> str:
    meter = "█" * (analysis.score + 1) + "░" * (4 - analysis.score)
    lines = [
        "Password Strength Analysis",
        f"Score: {analysis.score}/4 — {analysis.label}  [{meter}]",
        f"Estimated entropy: {analysis.entropy_bits:.1f} bits",
        f"Length: {analysis.length} | Unique characters: {analysis.unique_characters}",
        f"Policy: {'PASS' if analysis.policy_passed else 'FAIL'}",
        "",
    ]
    if analysis.policy_violations:
        lines.append("Policy violations:")
        lines.extend(f"  - {item}" for item in analysis.policy_violations)
        lines.append("")
    if analysis.findings:
        lines.append("Findings:")
        for finding in analysis.findings:
            label = f"[{finding.severity.label}]"
            if color:
                label = f"{COLORS[finding.severity]}{label}{RESET}"
            lines.append(f"  {label} {finding.id} — {finding.title}")
            lines.append(f"    {finding.detail}")
            lines.append(f"    Fix: {finding.recommendation}")
        lines.append("")
    lines.append("Estimated cracking time:")
    for name, value in analysis.crack_times.items():
        lines.append(f"  {name}: {value}")
    lines.append("")
    lines.append("Recommendations:")
    lines.extend(f"  - {item}" for item in analysis.recommendations)
    return "\n".join(lines)


def render_analysis_markdown(analysis: Analysis) -> str:
    lines = [
        "# Password Strength Analysis",
        "",
        f"- **Score:** {analysis.score}/4 ({analysis.label})",
        f"- **Entropy:** {analysis.entropy_bits:.1f} bits",
        f"- **Length:** {analysis.length}",
        f"- **Policy:** {'PASS' if analysis.policy_passed else 'FAIL'}",
        "",
        "## Findings",
        "",
    ]
    if not analysis.findings:
        lines.append("No findings.")
    for finding in analysis.findings:
        lines.extend([
            f"### {finding.severity.label}: {finding.id} — {finding.title}",
            "",
            finding.detail,
            "",
            f"**Recommendation:** {finding.recommendation}",
            "",
        ])
    lines.extend(["## Recommendations", ""])
    lines.extend(f"- {item}" for item in analysis.recommendations)
    return "\n".join(lines)


def render_json(data: Any) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False)


def write_output(content: str, output: str | None) -> None:
    if not output or output == "-":
        print(content)
        return
    path = Path(output).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content + "\n", encoding="utf-8")
