# Parrot Security Suite

**A local-first security console for Linux.**

Parrot Security Suite combines a modern desktop GUI with standalone CLI tools for checking and monitoring your own Linux system: system exposure, vulnerable packages, password hygiene, network activity, file integrity, firewall posture, and hardening recommendations.

> Local-first • Read-only where possible • Explicit confirmation for privileged actions • No telemetry

![Dashboard](assets/screenshots/dashboard.png)

## Why this project?

Many Linux security tools are powerful but fragmented. Parrot Security Suite aims to provide a clear, local, scriptable console for everyday system hygiene:

- What is exposed on this machine?
- Are security updates missing?
- Is the firewall active?
- Did important files change?
- What is my current risk score?
- What should I fix next?

## Tools

| Tool | Purpose | CLI |
|---|---|---|
| Vulnerability Scanner | Local system and dependency checks | `parrot-scan` |
| Password Strength Analyzer | Password analysis and secure generation | `parrot-password` |
| Network Traffic Monitor | Read-only local network visibility | `parrot-network` |
| File Integrity Monitor | Baseline hashing and change detection | `parrot-fim` |
| Security GUI | Unified desktop console | `parrot-gui` |

## Screenshots

| GUI | GUI |
|---|---|
| ![Vulnerability](assets/screenshots/vulnerability.png) | ![Password](assets/screenshots/password.png) |
| ![Network](assets/screenshots/network.png) | ![File Integrity](assets/screenshots/fim.png) |
| ![Firewall](assets/screenshots/firewall.png) | ![Hardening](assets/screenshots/hardening.png) |

More: [History](assets/screenshots/history.png), [Schedules](assets/screenshots/schedules.png), [Reports](assets/screenshots/reports.png), [Settings](assets/screenshots/settings.png).

## Quick start

```bash
git clone https://github.com/CyberJudea-Dev/parrot-security-suite.git
cd parrot-security-suite
./scripts/install-suite.sh
source .venv/bin/activate
parrot-gui
```

This is a full monorepo: cloning it gives you all tools and the GUI.

```text
parrot-security-suite/
  tools/
    parrot-vulnerability-scanner/
    parrot-password-strength-analyzer/
    parrot-network-traffic-monitor/
    parrot-file-integrity-monitor/
  gui/
  scripts/
  docs/
  assets/
```

For manual installation and distribution-specific notes, see [Install Guide](docs/INSTALL.md).

## CLI examples

```bash
parrot-scan system --skip-packages
parrot-password generate --mode passphrase --words 6
parrot-network snapshot --format json
parrot-fim init ./important --database baseline.db
parrot-fim check --database baseline.db
```

See [Tools Guide](docs/TOOLS.md).

## Safety model

- The GUI focuses on the local system.
- Monitoring is read-only where possible.
- Firewall and hardening actions require explicit confirmation.
- Firewall changes create backups first.
- Passwords are analyzed locally and are not stored.
- No telemetry is sent by default.

See [Security Policy](docs/SECURITY.md) and [Privacy](docs/PRIVACY.md).

## Project status

Pre-release. Public GitHub preparation is in progress.

## Documentation

- [Install Guide](docs/INSTALL.md)
- [Tools Guide](docs/TOOLS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Privacy](docs/PRIVACY.md)
- [FAQ](docs/FAQ.md)
- [Release Checklist](docs/RELEASE_CHECKLIST.md)
- [Contributing](CONTRIBUTING.md)

## License

MIT.
