# Parrot File Integrity Monitor

A local file integrity monitor with baseline hashing, change detection, live watching, and a modern interactive CLI dashboard.

- Create SQLite baselines of file hashes and metadata
- Detect added, deleted, modified, permission, symlink, and metadata changes
- Watch paths on an interval
- Export text or JSON reports
- Keep watched files read-only; only the baseline database is written

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

## Interactive UI

```bash
parrot-fim
```

The dashboard provides a persistent PARROT banner/version, arrow-key navigation, guided baseline creation, integrity checks, live watching, and baseline status.

## CLI examples

```bash
# Create a baseline
parrot-fim init /etc ./project --database baseline.db

# Check for changes
parrot-fim check --database baseline.db
parrot-fim check --database baseline.db --format json --output report.json

# Accept the current state as the new baseline
parrot-fim update --database baseline.db

# Live watch
parrot-fim watch --database baseline.db --interval 5 --duration 60
```

## Exit codes

| Exit | Meaning |
| --- | --- |
| 0 | No changes, or baseline operation succeeded |
| 1 | Integrity changes detected |
| 2 | Invalid input, missing baseline, or I/O error |
| 130 | Interrupted |

## Change severities

| Type | Default severity |
| --- | --- |
| added | MEDIUM |
| deleted | HIGH |
| modified | HIGH |
| permission | MEDIUM |
| symlink | HIGH |
| metadata | LOW |

## Development

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT.
