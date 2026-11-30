# Parrot Security Suite 0.2.0 — Release Notes

## Monorepo

This release consolidates all tools and the GUI into one repository. Cloning the repo and running `./scripts/install-suite.sh` installs the full suite.

## Highlights

- Unified desktop GUI for local Linux security checks.
- Standalone CLI tools with JSON output.
- Local system audit, dependency checks, password analysis, network monitoring, file integrity, firewall control, hardening recommendations, history, schedules, and PDF reports.
- Local-first design with no telemetry.
- Explicit confirmation and backups for firewall changes.

## Included components

| Component | Version |
|---|---|
| Vulnerability Scanner | 0.1.0 |
| Password Strength Analyzer | 0.1.0 |
| Network Traffic Monitor | 0.1.0 |
| File Integrity Monitor | 0.1.0 |
| Security GUI | 0.8.1 |

## Install

```bash
./scripts/install-suite.sh
source .venv/bin/activate
parrot-gui
```

## Artifacts

Python wheels and SHA256 checksums are generated in `dist/`.

## Known limitations

- Pre-release software.
- Linux-focused; Debian/Ubuntu/Parrot are primary targets.
- Some checks require elevated privileges.
- The suite is an assessment aid, not a guarantee of security.
- No remote GUI scanning; focus is the local system.

## Verification

```bash
./scripts/quality.sh
cd dist && sha256sum -c SHA256SUMS
```
