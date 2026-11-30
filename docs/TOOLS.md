# Tools Guide

## Vulnerability Scanner

Local system and dependency checks.

```bash
parrot-scan system
parrot-scan system --skip-packages
parrot-scan deps /path/to/project --format json
```

## Password Strength Analyzer

```bash
parrot-password analyze
printf '%s\n' "$PASSWORD" | parrot-password analyze --stdin --format json
parrot-password generate --mode passphrase --words 6
parrot-password generate --mode password --length 24 --format json
```

Do not pass real passwords as command-line arguments.

## Network Traffic Monitor

```bash
parrot-network snapshot --format json
parrot-network monitor --interval 1 --duration 30
parrot-network connections --listening
parrot-network interfaces
```

## File Integrity Monitor

```bash
parrot-fim init ./important --database baseline.db
parrot-fim check --database baseline.db
parrot-fim update --database baseline.db
parrot-fim watch --database baseline.db --interval 5
```

## GUI

```bash
parrot-gui
parrot-gui-runner
```

`parrot-gui-runner` executes due scheduled jobs headlessly.

## JSON output

Most CLI commands support `--format json`, making them suitable for scripting and integration.
