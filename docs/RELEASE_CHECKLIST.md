# Release Checklist

## Before public release

- [ ] Confirm repository names and visibility
- [ ] Confirm license files in every repo
- [ ] Confirm README install instructions
- [ ] Add screenshots / demo GIF
- [ ] Run full suite tests
- [ ] Build wheels for each tool
- [ ] Build GUI wheel
- [ ] Verify desktop entry and icon
- [ ] Verify privileged actions require confirmation
- [ ] Review privacy / telemetry statement
- [ ] Tag versions
- [ ] Generate checksums
- [ ] Prepare release notes

## Publishing

Publishing is performed manually by the maintainer.

Suggested order:

1. Tool repositories
2. GUI repository
3. Umbrella suite repository
4. GitHub Releases
5. Optional `.deb` / AppImage artifacts
