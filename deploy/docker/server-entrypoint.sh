#!/bin/sh
# With arguments: run that netguard command (e.g. `server init ...`, `peer add phone`).
# Without: render DNSentinel's config if asked, bring wg0 up, publish handshake
# events until stopped, then take wg0 down.
set -eu

if [ "$#" -gt 0 ]; then
    exec netguard "$@"
fi

# With NETGUARD_DNS_CONFIG set (deploy/server/compose.yaml), write DNSentinel's
# config there first. It goes to its own volume, so DNSentinel never sees server.key.
if [ -n "${NETGUARD_DNS_CONFIG:-}" ]; then
    netguard dns config --out "$NETGUARD_DNS_CONFIG"
fi

# NETGUARD_UP_ARGS is split into words on purpose, e.g. "--wan eth0 --ssh-port 2222".
# shellcheck disable=SC2086
netguard server up ${NETGUARD_UP_ARGS:-}

stop() {
    kill "$monitor" 2>/dev/null || true
    netguard server down
    exit 0
}
trap stop TERM INT

netguard server monitor &
monitor=$!
wait "$monitor"
