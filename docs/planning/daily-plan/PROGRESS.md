# Progress

Tick a day only when its **Check** passes. Mark skipped or partial days as such.

## Phase 0: Skeleton

| Day | Status | Notes |
| --- | --- | --- |
| 0 VPN fundamentals | ? | Reading; tick when the "ready for Day 1" list is done |
| 1–4 WireGuard by hand | ? | Needs `wireguard-tools` installed |
| 5 Repo scaffold | done (2026-12-20) | pyproject, Makefile, ruff, mypy --strict, pytest; venv + pip until uv is installed |
| 6 Events and bus | partial | `Event` schema, `publish()`, `read_events()` done and tested. **To do:** `BusServer` (Unix socket fan-out) |
| 7 Vendor DNSentinel | not started | Needs the DNSentinel repo URL and the branch merges |
| 8 CI and compose | not started | `.github/workflows/ci.yml`, `compose.yaml` |

## Phase 1: VPN core

| Day | Status | Notes |
| --- | --- | --- |
| 9 keys.py | done (2026-12-20) | RFC 7748 vector passes. `wg` interop tests skip until wireguard-tools is installed |
| 10 peers.py | done (2026-12-20) | Store, allocator, never-reuse rule, hypothesis test |
| 11 Rendering and QR | done (2026-12-20) | Golden files for server and client configs; QR as ASCII and PNG |
| 12 wg.py | done (2026-12-20) | FakeRunner tests; PSK on stdin; `sync()`. **To do:** a manual run against real namespaces |
| 13 CLI | done (2026-12-20) | `server init/show/render/sync/monitor`, `peer add/list/revoke`. Decision: no `peer qr` (the key is never stored); re-issue keys later with `peer rotate` if needed |
| 14 Handshake events | partial | `HandshakeTracker` and `server monitor` done; **to do:** check against a real interface |
| 15 Namespace integration test | not started | Needs root and wireguard-tools |
| 16 Deployment and phone | not started | Also needs `netguard server up` (create wg0 from the rendered config) |
