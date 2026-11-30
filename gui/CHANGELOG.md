# Changelog

## 0.8.1

- Removed Web/TLS scanning from the GUI.
- Removed web-target scheduled scans.
- GUI focus is now local system and dependency checks only.

## 0.8.0

- Removed Hebrew language support and RTL layout code.
- Removed Learning Center.
- Removed Attack Surface page.
- Removed Alert Center page.
- Simplified settings and navigation.

## 0.7.2

- Mirrored Hebrew layouts: metric cards, action rows, quick launch, and form columns.
- Improved RTL geometry handling beyond text alignment.

## 0.7.1

- Improved Hebrew RTL text alignment across pages and dynamic results.
- Translated main page headers through the language setting.

## 0.7.0

- Added Hebrew UI localization and RTL-style sidebar/layout switching.
- Added Hardening Wizard with recommendations, copyable commands, and selected safe actions.
- Added PDF report generation and scheduled PDF reports.
- Added Attack Surface map page.
- Added Learning Center and learning-mode explanations for findings.

## 0.6.0

- Added desktop notifications for new alerts via `notify-send`.
- Added alert export to JSON, CSV, and Markdown.
- Added dashboard risk score and 7-day alert/scan trend charts.
- Added notification toggle in Settings.

## 0.5.0

- Redesigned the Dashboard as a System Overview.
- Added live CPU, memory, disk, uptime, firewall, and alert metrics.
- Added system details, security posture, recent activity, and quick actions.

## 0.4.0

- Added a full light theme alongside the dark theme.
- Theme changes now rebuild the UI immediately from Settings.
- Added system appearance detection for the light/dark palette.

## 0.3.0

- Added Scan History with SQLite storage and result viewing.
- Added Alert Center with severity thresholds and acknowledgement.
- Added Scheduled Scans with a background scheduler and optional systemd user timer.
- Added headless `parrot-gui-runner` entry point.
- Added Settings page for alert threshold, retention, projects root, appearance, and UI scaling.

## 0.2.1

- Replaced the parrot icon with a transparent cutout, removing the background.
- Regenerated 128/256/512 icon assets and the desktop launcher icon.

## 0.2.0

- Added Firewall Control page for UFW status, policies, logging, and rules.
- Added explicit confirmations, rule backups, and SSH lockout warnings for firewall changes.
- Modernized the GUI with CustomTkinter: rounded cards, sidebar navigation, switches, pills, and scrollable result panels.
- Made the package version dynamic from `parrot_gui.__version__`.

## 0.1.0

- Initial unified desktop GUI for Vulnerability Scanner, Password Analyzer, Network Monitor, and File Integrity Monitor.
- Parrot icon, dark theme, dashboard, and JSON-backed tool integration.

## Versioning policy

The GUI version is stored in `parrot_gui/__version__` and read by the package build.

- Bug fixes / small UI tweaks: bump patch, e.g. `0.2.0 -> 0.2.1`.
- New features / pages: bump minor, e.g. `0.2.0 -> 0.3.0`.
- Breaking layout/API changes: bump major, e.g. `0.2.0 -> 1.0.0`.

Every GUI update should bump the version and add a changelog entry.
