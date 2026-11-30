# Architecture

## Overview

Parrot Security Suite is a monorepo containing local-first Linux security tools plus a unified desktop GUI.

```text
tools/   standalone CLI tools
gui/     desktop GUI
scripts/ install/check/build/release helpers
docs/    public documentation
```

```text
+---------------------------+
| Parrot Security GUI       |
| CustomTkinter desktop app |
+-------------+-------------+
              |
              | JSON / subprocess
              v
+---------------------------+       +---------------------------+
| Vulnerability Scanner     |       | Password Analyzer         |
| local system / deps       |       | strength / generation     |
+---------------------------+       +---------------------------+
+---------------------------+       +---------------------------+
| Network Traffic Monitor   |       | File Integrity Monitor    |
| /proc read-only           |       | SQLite baseline / hashes  |
+---------------------------+       +---------------------------+
```

## GUI integration

The GUI launches the CLI tools as subprocesses and consumes JSON output. This keeps the tools independently usable and testable.

## Storage

GUI history, alerts, schedules, and settings are stored in:

```text
~/.local/share/parrot-security-gui/parrot-gui.db
```

## Privileged actions

Firewall and selected hardening actions use `pkexec` or `sudo`. The GUI requires explicit confirmation and creates backups before firewall changes.

## Safety model

- Read-only monitoring by default
- No telemetry
- No remote scanning in the GUI
- Explicit confirmation for destructive actions
- Local password analysis; passwords are not stored
