# Progress

Tick a day only when its **Check** passes. Mark skipped or partial days as such.

## Phase 0: Skeleton

| Day | Status | Notes |
| --- | --- | --- |
| 0 VPN fundamentals | ? | Reading; tick when the "ready for Day 1" list is done |
| 1–4 WireGuard by hand | ? | The tools are installed now; the exercises are yours to do by hand |
| 5 Repo scaffold | done (2026-12-20) | pyproject, Makefile, ruff, mypy --strict, pytest, `uv.lock` |
| 6 Events and bus | partial | `Event` schema, `publish()`, `read_events()` done and tested. **To do:** `BusServer` (Unix socket fan-out) |
| 7 Vendor DNSentinel | not started | Needs the DNSentinel repo URL and the branch merges |
| 8 CI and compose | partial | `.github/workflows/ci.yml` (check, integration, image), not yet run on GitHub. **To do:** the `dns` CI job and `compose.yaml` (both after Day 7) |

## Phase 1: VPN core

| Day | Status | Notes |
| --- | --- | --- |
| 9 keys.py | done (2026-12-20) | RFC 7748 vector; interop with real `wg genkey` and `wg pubkey` passes |
| 10 peers.py | done (2026-12-20) | Store, allocator, never-reuse rule, hypothesis test |
| 11 Rendering and QR | done (2026-12-20) | Golden files for server and client configs; QR as ASCII and PNG |
| 12 wg.py | done (2026-12-20) | FakeRunner tests; PSK on stdin; `sync()`; checked against real kernel WireGuard in the Day 15 tests |
| 13 CLI | done (2026-12-20) | `server init/show/up/down/render/sync/monitor`, `peer add/list/revoke`. Decision: no `peer qr` (the client key is never stored) |
| 14 Handshake events | done (2026-12-20) | `HandshakeTracker`; the integration test sees `phone up` from a real handshake |
| 15 Namespace integration test | done (2026-12-20) | 6 tests: tunnel ping, handshake event, revoke cuts off, live add with 0% loss, idempotent up/down, NAT table. Run with `make test-integration-docker` (no sudo) or `make test-integration` |
| 16 Deployment and phone | partial | Docker image (smoke-tested locally: up, live add, NAT, clean stop), systemd unit, [deploy/README.md](../../../deploy/README.md). **To do (you):** deploy to EC2 and the real phone check |
