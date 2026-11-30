.PHONY: test build clean run

test:
	python3 -m unittest discover -s tests -v

run:
	python3 -m parrot_gui

build:
	python3 -m pip wheel --no-deps --wheel-dir dist .

clean:
	rm -rf build dist *.egg-info
	find parrot_gui tests -type d -name __pycache__ -prune -exec rm -rf {} +
