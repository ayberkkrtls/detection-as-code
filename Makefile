PY ?= python

.PHONY: all lint test convert coverage check-generated clean

all: lint test convert coverage

lint:
	$(PY) tools/lint.py

test:
	$(PY) -m pytest -q

convert:
	$(PY) tools/convert.py

coverage:
	$(PY) tools/coverage.py

# Used by CI: regenerated artefacts must match what is committed.
check-generated: convert coverage
	git diff --exit-code -- queries docs README.md

clean:
	rm -rf .pytest_cache **/__pycache__
