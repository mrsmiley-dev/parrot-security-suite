# Parrot Security Suite

A local-first security toolkit for Linux, with a unified desktop GUI and standalone CLI tools.

> Status: pre-release / public GitHub preparation in progress.

## Tools

| Tool | Purpose | CLI |
|---|---|---|
| Parrot Vulnerability Scanner | Local system and dependency checks | `parrot-scan` |
| Parrot Password Strength Analyzer | Password analysis and secure generation | `parrot-password` |
| Parrot Network Traffic Monitor | Read-only local network visibility | `parrot-network` |
| Parrot File Integrity Monitor | Baseline hashing and change detection | `parrot-fim` |
| Parrot Security GUI | Unified desktop console | `parrot-gui` |

## Design principles

- Local-first: no telemetry by default
- Read-only where possible
- Explicit confirmation for privileged or destructive actions
- Standard-library-first CLI tools
- Modern desktop GUI built with CustomTkinter
- Scriptable JSON output

## Repository layout

This is the umbrella project. The individual tools live in sibling repositories/directories:

```text
Projects/
  parrot-security-suite/          # umbrella docs, scripts, release prep
  parrot-vulnerability-scanner/
  parrot-password-strength-analyzer/
  parrot-network-traffic-monitor/
  parrot-file-integrity-monitor/
  parrot-security-gui/
```

## Quick local development install

```bash
./scripts/install-suite.sh
source .venv/bin/activate
parrot-gui
```

## Run suite checks

```bash
./scripts/check-suite.sh
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Security policy](docs/SECURITY.md)
- [Release checklist](docs/RELEASE_CHECKLIST.md)

## License

MIT.
