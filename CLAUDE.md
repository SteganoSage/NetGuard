# CLAUDE.md

NetGuard is a WireGuard VPN with a MITM detector, a response controller, DNSentinel as its DNS engine, an optional honeypot, and one dashboard. Read these before non-trivial work:

- `docs/planning/NetGuard Phase-wise Implementation Plan.md`: the scope and the "done when" criteria. This is the source of truth for what gets built.
- `docs/planning/daily-plan/`: the day-by-day plan. `PROGRESS.md` there shows the current day. Work on the current day's task unless asked otherwise, and do not build ahead into later phases.
- `docs/planning/daily-plan/README.md#changes-to-the-phase-plan`: decisions that refine the phase plan (server agent, event `id` and `v`, JSONL as the bus, no stored client keys, injected time).

## Environment

- Development happens in **Ubuntu 24.04 on WSL2** (or Linux, a Pi, EC2). Run git, `make`, `uv`, `wg`, `ip` and `nft` **inside WSL/Linux**, never from Windows. Windows git on the `\\wsl.localhost` path fails with "dubious ownership".
- Python 3.12, managed with `uv`. The package is at `src/netguard/`. The CLI entry point is `netguard`.
- Anything that touches `wg`, `ip netns`, `nft` or raw sockets needs root or `CAP_NET_ADMIN`/`CAP_NET_RAW`. Do not run these commands without the user's approval, because they change the host's network state.

## Commands

```bash
make check              # ruff + mypy --strict + unit and replay tests (run before every commit)
make test-integration   # namespace tests; needs sudo and the WireGuard module
make test-integration-docker  # same tests in a throwaway privileged container, no sudo needed
make image             # build the VPN server image (deploy/docker/Dockerfile.server)
cmake -S dns -B build/dns -G Ninja && cmake --build build/dns && ctest --test-dir build/dns
docker compose up -d dns   # DNSentinel on 127.0.0.1:5300 (dig @127.0.0.1 -p 5300 example.com)
make lab-up / make lab-run SCENARIO=<name> N=<runs>    # Phase 6 attack lab
```

## Layout

```
src/netguard/
  events/         Event schema (pydantic v2) and the bus: publish() appends JSONL, BusServer fans out over a Unix socket
  vpn/            keys, wg wrapper, peer store and allocator, templates, CLI
  client/         kill switch (nftables), netguard-client
  detector/       Detector base class, sniffer, profiles and baselines, one module per detector, engine
  controller/     state machine (pure), actions, executor, audit
  agent/          server-side FastAPI on 10.8.0.1: vantage views, DNSentinel commands, alert forwarding
  dns/            NetGuard-side DNSentinel clients (event socket reader, command client)
  dashboard_api/  FastAPI backend, ingestion, SSE
  honeypot/       decoys (Phase 7)
dns/              DNSentinel, vendored as a git subtree. DO NOT EDIT HERE.
dashboard/        React frontend
deploy/           Docker, systemd, nftables and DNSentinel templates
lab/              attack lab compose file, images, scenarios, runner, results
tests/            unit/, replay/ (pcap), integration/ (root), e2e/ (Playwright), fixtures/
docs/notes/       design notes written as work goes on
```

## Rules

**DNSentinel (`dns/`)**
- Never edit files under `dns/` directly (the one exception is `dns/PATCHES.md`, which NetGuard owns). It is DNSentinel's `dns-tunneling` branch at `8ec622e`, vendored with `git subtree` from the `dnsentinel` remote. Make changes on a `netguard` branch of the DNSentinel repo (created from `dns-tunneling` for the first patch), then `git subtree pull --prefix=dns dnsentinel netguard --squash`, and add a row to `dns/PATCHES.md`.
- NetGuard adapts to DNSentinel's interfaces. Do not reshape NetGuard around DNSentinel's internals. Only two patches are planned: `--envelope` (Python) and `set_mode` (C++).
- Check DNSentinel's real socket protocol and field names against its source or `tests/fixtures/dnsentinel/`. Do not guess them.

**Code**
- Run external tools through the single runner in each wrapper, with argument lists only. Never use `shell=True`. Pass secrets such as PSKs on stdin, never in arguments.
- Detector, engine and controller logic never calls `time.time()`. Time comes from `pkt.time` or an injected `now`, so replays and property tests stay deterministic.
- Every event is a `netguard.events.Event`. Add a `kind` rather than a new schema. Changing the schema means bumping `v`.
- Controller actions are idempotent ("ensure X"), audited (`action_taken` with `caused_by`), and respect `--dry-run`.
- Active probes must not change network state (DHCP DISCOVER only, never REQUEST) and must be rate-limited.
- Client private keys are never stored. Revoked tunnel IPs are never reused.

**Tests**
- Every detector rule needs a replay test on an attack pcap, and a replay test on a benign pcap that could set it off. Fixtures go in `tests/fixtures/pcap/{attack,benign}/`, each listed in `INDEX.md`.
- Integration tests that need root or the WireGuard module must skip themselves when these are missing.
- Golden-file tests (configs, nft rulesets) are updated only on purpose, with `--update-golden`.

**Safety**
- Attack tools (Bettercap, Responder, mitmproxy, rogue dnsmasq, Scapy spoofing) run **only** inside the lab networks (`internal: true`) or the throwaway namespaces. Never against the user's real LAN or any third party.
- The dashboard and the agent never bind to a public interface. The dashboard is on `127.0.0.1`, and the agent is on `10.8.0.1` or behind a pinned certificate, always with a token.
- Do not commit keys, tokens, `.env` files, or pcaps from the real network (they contain other people's traffic). Lab pcaps are fine.

**Honesty**
- The README results table and the resume lines contain measured numbers only. Anything not built is marked *planned* or *stretch*.
