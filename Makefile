PYTHON ?= python3
VENV_PY := $(wildcard .venv/bin/python)
ANG_PY := $(wildcard .venv-angr/bin/python)
TEST_PY := $(if $(VENV_PY),$(VENV_PY),$(PYTHON))

.PHONY: help test test-angr test-all clean

help:
	@echo "make test       Run the end-to-end test suite (uses .venv if present, else python3)"
	@echo "make test-angr  Run the angr harness tests (uses .venv-angr if present, else python3)"
	@echo "make test-all   Run both"
	@echo "make clean      Remove Python caches and temporary test files"

test:
	$(TEST_PY) -m unittest discover -s tests -v

test-angr:
	$(if $(ANG_PY),$(ANG_PY),$(PYTHON)) -m unittest -v tests.test_scripts.TestAngr

test-all: test test-angr

clean:
	find . -type d -name __pycache__ -not -path './.venv*/*' -prune -exec rm -rf {} +
	find . -type f -name '*.pyc' -not -path './.venv*/*' -delete
