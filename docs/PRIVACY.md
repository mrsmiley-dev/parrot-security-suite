# Privacy

Parrot Security Suite is designed to be local-first.

## What stays local

- Password analysis
- Generated secrets
- Scan history
- Alerts
- Schedules
- Settings
- File integrity baselines
- Network snapshots

## Network access

The CLI vulnerability scanner may query OSV.dev for dependency/package advisories. This sends package names/ecosystems/versions, not source code.

The GUI itself does not send telemetry.

## Privileged actions

Firewall and selected hardening actions may use `pkexec` or `sudo`. These actions are explicit and confirmed by the user.

## Data storage

GUI data:

```text
~/.local/share/parrot-security-gui/parrot-gui.db
```

File integrity baselines are stored wherever you choose with `--database`.

## Sensitive data

Reports may contain system details. Store and share them carefully.
