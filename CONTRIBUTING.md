# Contributing

Thanks for your interest in Parrot Security Suite.

## Development setup

```bash
./scripts/install-suite.sh
source .venv/bin/activate
./scripts/check-suite.sh
```

## Guidelines

- Keep tools local-first and scriptable.
- Prefer read-only checks by default.
- Require explicit confirmation for destructive or privileged actions.
- Add tests for new behavior.
- Keep JSON output stable where possible.
- Update changelogs and versions for user-facing changes.

## Pull requests

- Describe the problem and solution.
- Include test results.
- Keep changes focused.
- Do not commit secrets, scan reports, or local databases.

## Security issues

Please follow [SECURITY.md](docs/SECURITY.md) instead of opening public issues for sensitive vulnerabilities.
