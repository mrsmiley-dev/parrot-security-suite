.PHONY: install check manifest

install:
	./scripts/install-suite.sh

check:
	./scripts/check-suite.sh

manifest:
	python3 -m json.tool suite.json
