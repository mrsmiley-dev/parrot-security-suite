# Publishing Guide

Publishing is performed manually by the maintainer.

## 1. Create GitHub repositories

Suggested repository names:

- `parrot-vulnerability-scanner`
- `parrot-password-strength-analyzer`
- `parrot-network-traffic-monitor`
- `parrot-file-integrity-monitor`
- `parrot-security-gui`
- `parrot-security-suite`

## 2. Add remotes

Example:

```bash
OWNER=your-github-name

for repo in \
  parrot-vulnerability-scanner \
  parrot-password-strength-analyzer \
  parrot-network-traffic-monitor \
  parrot-file-integrity-monitor \
  parrot-security-gui \
  parrot-security-suite
do
  git -C "../$repo" remote add origin "git@github.com:$OWNER/$repo.git"
done
```

Run from `parrot-security-suite`, or adjust paths.

## 3. Push branches and tags

```bash
for repo in \
  parrot-vulnerability-scanner \
  parrot-password-strength-analyzer \
  parrot-network-traffic-monitor \
  parrot-file-integrity-monitor \
  parrot-security-gui \
  parrot-security-suite
do
  git -C "../$repo" push -u origin main
  git -C "../$repo" push --tags
done
```

## 4. Create GitHub Releases

Suggested tags:

| Repository | Tag |
|---|---|
| parrot-vulnerability-scanner | v0.1.0 |
| parrot-password-strength-analyzer | v0.1.0 |
| parrot-network-traffic-monitor | v0.1.0 |
| parrot-file-integrity-monitor | v0.1.0 |
| parrot-security-gui | v0.8.1 |
| parrot-security-suite | v0.1.0 |

Upload artifacts from:

```text
parrot-security-suite/dist/
```

Recommended suite release assets:

- `parrot-security-suite-0.1.0.tar.gz`
- `parrot-security-suite-0.1.0.tar.gz.sha256`
- individual wheels
- `SHA256SUMS`
- `RELEASE_NOTES.md`

## 5. Verify CI

The suite CI workflow expects the tool repositories to exist under the same GitHub owner.

## 6. Optional next distribution steps

- `.deb` packages
- AppImage
- Ubuntu PPA
- documentation site

## Privacy note before publishing

Screenshots may show local hostname, username, interfaces, and system details. Review them before making the repository public if you want to avoid exposing local environment details.
