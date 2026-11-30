# Final Review

## Layout

The suite is a full monorepo. Cloning `parrot-security-suite` provides all tools and the GUI.

## Checks performed

- Suite install script works
- Suite test script works
- Quality script works
- Compileall passes
- Critical Ruff checks pass
- Extended E/F Ruff checks pass after cleanup
- All 165 tests pass
- Wheels build successfully
- SHA256 checksums verify
- Release bundle builds
- Local tags created
- No `.venv`, `dist/`, or `.db` files tracked
- No obvious private-key/cloud-key patterns found in tracked files

## Test totals

| Component | Tests |
|---|---|
| Vulnerability Scanner | 82 |
| Password Analyzer | 23 |
| Network Monitor | 13 |
| File Integrity Monitor | 16 |
| GUI | 31 |
| Total | 165 |

## Known considerations

- Screenshots were sanitized: hostname, username, interface names, and local paths are blurred.
- CI assumes repositories are published under the same GitHub owner.
- `.deb` / AppImage are future work.
- The suite is an assessment aid, not a security guarantee.

## Publishing

See [PUBLISHING.md](PUBLISHING.md).
