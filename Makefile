VENV ?= .venv
BIN := $(VENV)/bin

.PHONY: venv check lint fmt typecheck test test-integration clean

# Uses uv when it is installed, otherwise the standard venv and pip.
venv:
	@if command -v uv >/dev/null 2>&1; then \
		uv venv $(VENV) && uv pip install --python $(VENV) -e '.[dev]'; \
	else \
		python3 -m venv $(VENV) && $(BIN)/pip install -e '.[dev]'; \
	fi

check: lint typecheck test

lint:
	$(BIN)/ruff check .
	$(BIN)/ruff format --check .

fmt:
	$(BIN)/ruff check --fix .
	$(BIN)/ruff format .

typecheck:
	$(BIN)/mypy

test:
	$(BIN)/pytest tests/unit tests/replay -q

# Needs root and the WireGuard module; the tests skip themselves otherwise.
test-integration:
	sudo $(BIN)/pytest tests/integration -q

clean:
	rm -rf .mypy_cache .ruff_cache .pytest_cache .hypothesis
