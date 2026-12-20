#!/usr/bin/env bash
# Run the root-only integration tests inside a throwaway privileged container.
#
# The network namespaces, veth pairs and wg interfaces the tests create live
# inside the container's own network namespace, so the host's network is never
# touched, and no sudo is needed (only membership of the docker group).
# The host kernel must provide the WireGuard module (WSL2, Ubuntu and EC2 do).
set -euo pipefail
cd "$(dirname "$0")/../.."

docker run --rm --privileged \
    -v "$PWD":/src:ro \
    -e DEBIAN_FRONTEND=noninteractive -e PIP_DISABLE_PIP_VERSION_CHECK=1 \
    python:3.12-slim \
    bash -euo pipefail -c '
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends \
            wireguard-tools iproute2 iputils-ping nftables >/dev/null
        mkdir /work
        tar -C /src --exclude=.venv --exclude=.git --exclude="*cache*" -cf - . | tar -C /work -xf -
        cd /work
        pip install -q --root-user-action=ignore -e ".[dev]"
        pytest -p no:cacheprovider tests/integration -v "$@"
    ' _ "$@"
