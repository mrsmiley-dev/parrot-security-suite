.PHONY: test build clean

test:
	python3 -m unittest discover -s tests -v

build:
	python3 -m pip wheel --no-deps --wheel-dir dist .

clean:
	rm -rf build dist *.egg-info
	find parrot_password tests -type d -name __pycache__ -prune -exec rm -rf {} +
