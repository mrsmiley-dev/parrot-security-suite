"""Headless runner for scheduled scans."""

from __future__ import annotations

import json

from .scheduler import run_due_schedules


def main() -> int:
    outcomes = run_due_schedules()
    print(json.dumps({"ran": len(outcomes), "outcomes": outcomes}, indent=2))
    return 0 if all(item["ok"] for item in outcomes) else 1


if __name__ == "__main__":
    raise SystemExit(main())
