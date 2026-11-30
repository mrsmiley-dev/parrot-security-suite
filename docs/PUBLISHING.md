# Publishing Guide

Publishing is performed manually by the maintainer.

## 1. Create one GitHub repository

Suggested name:

```text
parrot-security-suite
```

This is a full monorepo containing all tools and the GUI.

## 2. Add remote

```bash
git remote add origin git@github.com:CyberJudea-Dev/parrot-security-suite.git
```

## 3. Push branch and tag

```bash
git push -u origin main
git push --tags
```

## 4. Create GitHub Release

Suggested tag:

```text
v0.2.0
```

Upload artifacts from:

```text
dist/
```

Recommended release assets:

- `parrot-security-suite-0.2.0.tar.gz`
- `parrot-security-suite-0.2.0.tar.gz.sha256`
- individual wheels
- `SHA256SUMS`
- `RELEASE_NOTES.md`

## 5. Verify CI

The CI workflow runs from this single repository.

## 6. Optional next distribution steps

- `.deb` packages
- AppImage
- Ubuntu PPA
- documentation site

## Privacy note

Screenshots have been sanitized: local hostname, username, interface names, and local paths are blurred. Review new screenshots before publishing.
