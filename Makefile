.PHONY: install check quality manifest artifacts desktop desktop-remove

install:
	./scripts/install-suite.sh

check:
	./scripts/check-suite.sh

quality:
	./scripts/quality.sh

manifest:
	python3 -m json.tool suite.json

artifacts:
	./scripts/build-artifacts.sh

desktop:
	./scripts/install-desktop.sh

desktop-remove:
	./scripts/uninstall-desktop.sh
