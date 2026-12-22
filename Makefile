VENV ?= .venv
BIN := $(VENV)/bin

.PHONY: venv check lint fmt typecheck test test-integration test-integration-docker image dns-test clean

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
# No cache or bytecode, so root never leaves root-owned files in the repo.
test-integration:
	sudo env PYTHONDONTWRITEBYTECODE=1 $(BIN)/pytest -p no:cacheprovider tests/integration -v

# The same tests in a throwaway privileged container: no sudo, host network untouched.
test-integration-docker:
	bash scripts/dev/integration-in-docker.sh

image:
	docker build -f deploy/docker/Dockerfile.server -t netguard-server .

# DNSentinel (vendored in dns/). Needs cmake, ninja, libssl-dev, and numpy + lightgbm
# for its Python ML tests.
dns-test:
	cmake -S dns -B build/dns -G Ninja -DCMAKE_BUILD_TYPE=Release
	cmake --build build/dns
	ctest --test-dir build/dns --output-on-failure -j"$$(nproc)"

clean:
	rm -rf .mypy_cache .ruff_cache .pytest_cache .hypothesis
