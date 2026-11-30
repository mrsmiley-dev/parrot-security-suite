# Suite Changelog

## 0.2.0 — monorepo

- Converted the suite to a full monorepo.
- All tools now live under `tools/`.
- GUI now lives under `gui/`.
- Install/check/quality/build scripts use internal paths.
- CI works from a single repository.
- GUI auto-detects the monorepo tool layout.

## 0.1.0 — preparation release

- Created umbrella suite structure.
- Added public documentation, screenshots, install guides, and GitHub templates.
- Added suite install/check/build/desktop scripts.
- Added local wheel artifacts and SHA256 checksums.
- Added CI workflow and quality checks.

### Included tool versions

- parrot-vulnerability-scanner 0.1.0
- parrot-password-strength-analyzer 0.1.0
- parrot-network-traffic-monitor 0.1.0
- parrot-file-integrity-monitor 0.1.0
- parrot-security-gui 0.8.1
