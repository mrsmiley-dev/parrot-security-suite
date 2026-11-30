# Packaging

## Current local artifacts

Build wheels and checksums:

```bash
./scripts/build-artifacts.sh
```

Output:

```text
dist/
  *.whl
  SHA256SUMS
```

## Desktop integration

Install the suite launcher:

```bash
./scripts/install-suite.sh
./scripts/install-desktop.sh
```

Remove it:

```bash
./scripts/uninstall-desktop.sh
```

## Future distribution targets

- `.deb` for Debian/Ubuntu/Parrot
- AppImage for portable Linux distribution
- Optional PPA for Ubuntu

These are not built yet.
