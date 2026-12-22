# Progress

Tick a day only when its **Check** passes. Mark skipped or partial days as such.

## Phase 0: Skeleton

| Day | Status | Notes |
| --- | --- | --- |
| 0 VPN fundamentals | ? | Reading; tick when the "ready for Day 1" list is done |
| 1–4 WireGuard by hand | ? | The tools are installed now; the exercises are yours to do by hand |
| 5 Repo scaffold | done (2026-12-20) | pyproject, Makefile, ruff, mypy --strict, pytest, `uv.lock` |
| 6 Events and bus | partial | `Event` schema, `publish()`, `read_events()` done and tested. **To do:** `BusServer` (Unix socket fan-out) |
| 7 Vendor DNSentinel | done (2026-12-23) | `dns-tunneling` @ `8ec622e` as a squashed subtree (side branches not merged, see `dns/PATCHES.md`). In a clean Ubuntu 24.04 container: builds, 437 of 438 ctest tests pass and the last (`ml_python`, 116 tests) passes with numpy + lightgbm installed; 2 end-to-end tests skip by design |
| 8 CI and compose | partial | `compose.yaml` `dns` service checked: A, AAAA, TCP, NXDOMAIN and caching through `127.0.0.1:5300`. CI has check, integration, image and dns jobs. **To do:** see them green on GitHub |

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
| 16 Deployment and phone | done (2026-12-23) | Deployed on EC2 with the Docker image; a real phone joined by QR code and browsed through the server (reported by Dhruv). Docker image, systemd unit, [deploy/README.md](../../../deploy/README.md) |

**Phase 1 is done (2026-12-23).** Left over from Phase 0: `BusServer` (Day 6) and a green CI run on GitHub (Day 8).
