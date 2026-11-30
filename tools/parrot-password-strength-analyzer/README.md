# Parrot Password Strength Analyzer

A local-first password strength analyzer and secure secret generator with a modern interactive CLI dashboard.

- Analyze passwords without storing or logging them
- Detect common passwords, leetspeak variants, personal terms, sequences, repeats, and keyboard patterns
- Estimate entropy and cracking time under several attack models
- Apply configurable length and character-class policies
- Generate cryptographically secure passphrases and passwords
- Export text, JSON, or Markdown reports

> Passwords are processed locally. Do not pass real passwords as command-line arguments; use the hidden prompt or `--stdin`.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

## Interactive UI

```bash
parrot-password
```

The dashboard provides a persistent PARROT banner/version, arrow-key navigation, hidden password input, color-coded strength results, and secure generation flows.

## CLI examples

```bash
# Hidden interactive prompt
parrot-password analyze

# Read one password line from stdin
printf '%s\n' "$PASSWORD" | parrot-password analyze --stdin --format json

# Apply a policy
parrot-password analyze --stdin --min-length 16 --require-upper --require-digit --require-symbol --avoid username --avoid example.com

# Generate secrets
parrot-password generate --mode passphrase --words 6
parrot-password generate --mode password --length 24 --count 5 --format json
```

## Exit codes

| Exit | Meaning |
| --- | --- |
| 0 | Analysis met the selected score threshold, or generation succeeded |
| 1 | Score below `--min-score`, or policy failed with `--fail-policy` |
| 2 | Invalid input or I/O error |
| 130 | Interrupted |

## Development

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT.
