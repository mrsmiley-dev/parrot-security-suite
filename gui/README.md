# Parrot Security Suite GUI

Current version: **0.8.1**

A unified desktop GUI for the Parrot security tools:

- Vulnerability Scanner
- Password Strength Analyzer
- Network Traffic Monitor
- File Integrity Monitor
- Firewall Control (UFW)
- Scan History
- Scheduled Scans
- Hardening Wizard
- PDF Reports
- Settings

The GUI uses CustomTkinter for a modern rounded dark interface and launches the existing CLI tools, displaying their JSON reports in cards, pills, and scrollable result panels. The parrot image is used as the application icon.

## Requirements

- Python 3.11+
- Tkinter (`python3-tk` on Debian/Parrot if missing)
- CustomTkinter and Pillow (installed automatically with the package)
- The four sibling tool projects under the same `Projects` directory

Expected layout:

```text
Projects/
  parrot-security-gui/
  parrot-vulnerability-scanner/
  parrot-password-strength-analyzer/
  parrot-network-traffic-monitor/
  parrot-file-integrity-monitor/
```

If your tools live elsewhere, set:

```bash
export PARROT_PROJECTS_ROOT=/path/to/Projects
```

## Install and run

```bash
cd /home/cyebrjudea/Projects/parrot-security-gui
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
parrot-gui
```

Or without installation:

```bash
python3 -m parrot_gui
```

## Desktop launcher

A `.desktop` file is included. To install it for your user:

```bash
mkdir -p ~/.local/share/applications
cp parrot-security-gui.desktop ~/.local/share/applications/
```

If the project path differs, update the `Exec` and `Icon` paths in the desktop file.

## History, alerts, and schedules

The GUI stores scan history, alerts, schedules, and settings in:

```text
~/.local/share/parrot-security-gui/parrot-gui.db
```

Scheduled scans run while the GUI is open. For headless runs, install the optional systemd user timer from the Scheduled Scans page, or run:

```bash
parrot-gui-runner
```

The runner executes due schedules and records results/alerts.

## Notes

- Passwords are sent only to the local password analyzer through stdin and are not stored by the GUI.
- Network monitoring is read-only.
- File integrity operations write only the selected baseline database.
- Remote vulnerability scans require the explicit remote-authorization checkbox.
- Firewall control uses UFW and requires privilege escalation through `pkexec` or `sudo`.
- Firewall write operations require explicit confirmation and save a rule backup first.
- Reset/disable actions are marked dangerous and can remove protection; use them carefully.

## Development

```bash
python3 -m unittest discover -s tests -v
```

## Versioning

The GUI version lives in `parrot_gui/__version__`. Every GUI update should bump that version and add a `CHANGELOG.md` entry. See the changelog for the versioning policy.

## License

MIT.
