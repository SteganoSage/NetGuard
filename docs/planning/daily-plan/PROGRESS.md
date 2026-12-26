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

## Phase 2: DNS and kill switch

| Day | Status | Notes |
| --- | --- | --- |
| 17 Kill switch by hand | ? | By-hand exercise, yours to do |
| 18 IPv6 leak, event socket | partial | Event socket captured from a real DNSentinel: `tests/fixtures/dnsentinel/stream.jsonl` (11 lines: replies, queries, a dynamic-rule block, a DGA score in monitor mode) and `commands.md`. The socket is mode 0600 and owned by DNSentinel's user (root in its container), so readers run as root in the `vpn` container. `netguard dns watch` replaces `watch_dns_events.py`. **To do (by hand):** the IPv6 leak exercise and its note |
| 19 Resolver wiring, attribution | done (2026-12-26) | `netguard dns config` renders DNSentinel's config from `server.json` (listens on `10.8.0.1:53`, allows `10.8.0.0/24` only, metrics on `127.0.0.1:9153`). Client configs default to `DNS = 10.8.0.1` (goldens updated on purpose). `PeerDirectory`, `EventSocket` (async reader and commands), `netguard dns watch/ping`. `deploy/server/compose.yaml`: `dns` uses `network_mode: service:vpn` instead of the plan's `network_mode: host`, because `wg0` lives in the `vpn` container's namespace. Checked in throwaway containers: a WireGuard client joined as `phone` and resolved through the tunnel, `dns watch` named each query `phone`, and DNSentinel followed a `vpn` restart. On EC2 (reported by Dhruv, 2026-12-26): the phone's queries reach DNSentinel at `10.8.0.1` and `dns watch` shows them as `phone` |
| 20 Server nftables | done locally (2026-12-26) | `table inet netguard_wg0` from `src/netguard/vpn/templates/server.nft.j2`, applied by `server up` (`--wan` replaces `--masquerade`, which still works as an alias), printed by `server firewall`. Peers reach only DNS and ping on `10.8.0.1`; peer isolation by default; IPv4 NAT out of `--wan`, IPv6 from peers dropped (decision in [docs/notes/server-firewall.md](../../notes/server-firewall.md)); anti-spoofing; MSS clamping; input policy drop except WireGuard, SSH, ICMP and DHCP. 2 golden files, 4 new namespace tests with controls (10/10 pass), `nft -c` passes on nftables 1.0.9 and 1.1.3. The compose stack in containers: DNS and NAT work for two peers with the ruleset on. **To do:** the check on EC2 (phone browses, a second peer cannot ping it) |
