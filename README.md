# NetGuard

**A WireGuard VPN that knows when it is needed.** NetGuard watches the local network for man-in-the-middle attacks such as ARP spoofing, rogue DHCP and router advertisements, LLMNR and mDNS poisoning, DNS tampering, TLS interception and SSL stripping. When it sees one, it brings up a WireGuard tunnel with a kill switch and tightens its own DNS resolver, DNSentinel. It reports everything to one local dashboard.

> **Status: in development (Phase 2 of 7).** Anything not yet built is marked *planned*. The results table is filled in only from measured runs. See the [day-by-day plan](docs/planning/daily-plan/README.md) for progress.

## Architecture

```
   Laptop / Raspberry Pi (inside the LAN)                 VPN server (EC2 or Pi)
  ┌───────────────────────────────────────┐         ┌──────────────────────────────┐
  │ detector ── ARP, DHCP/RA, LLMNR/mDNS, │         │ WireGuard (wg0, 10.8.0.1)     │
  │             DNS and TLS consistency    │  WG     │ DNSentinel (resolver for     │
  │      │                                 │ tunnel  │   every peer, ML alerts)     │
  │      ▼                                 │◄───────►│ server agent (vantage view,  │
  │ event bus (JSONL + Unix socket)        │         │   DNS commands, alert feed)  │
  │      │                                 │         └──────────────────────────────┘
  │      ▼                                 │
  │ controller (NORMAL → SUSPECT →         │
  │   UNDER_ATTACK → RECOVERING)           │
  │   └─ tunnel + kill switch, DNS enforce │
  │ dashboard (127.0.0.1 only, live SSE)   │
  └───────────────────────────────────────┘
```

Detection has to run **inside** the LAN, because link-layer attacks such as ARP and DHCP cannot be seen from anywhere else. The VPN server also acts as a trusted vantage point: the detector compares its own DNS and TLS answers with the server's.

| Component | Path | What it does | Status |
| --- | --- | --- | --- |
| Events | `src/netguard/events/` | One event schema (pydantic) and an append-only bus | schema and publish done; socket fan-out planned |
| VPN | `src/netguard/vpn/`, `src/netguard/client/` | Peer manager (keys, IP allocation, configs, QR codes, live revocation), server up/down, nftables kill switch, leak tests | peer manager, server and server firewall done ([deploy guide](deploy/README.md)); client kill switch and leak tests planned |
| Detector | `src/netguard/detector/` | Plugin detectors over a shared Scapy sniffer, with per-network baselines and an incident engine | planned |
| Controller | `src/netguard/controller/` | A state machine with hysteresis that drives idempotent, audited actions | planned |
| Server agent | `src/netguard/agent/` | Runs on the VPN server: vantage views, DNSentinel commands, alert forwarding | planned |
| DNS | `dns/`, `src/netguard/dns/` | [DNSentinel](dns/README.md), vendored as a git subtree (patches in `dns/PATCHES.md`), as the VPN's resolver; NetGuard renders its config and reads its event socket | resolver on `10.8.0.1` with per-peer query attribution done; detector-driven blocking planned |
| Dashboard | `dashboard/`, `src/netguard/dashboard_api/` | React and FastAPI with Server-Sent Events | planned |
| Lab | `lab/` | A Docker attack lab, a scenario runner and evaluation scripts | planned |
| Honeypot | `src/netguard/honeypot/` | SSH, HTTP, Telnet and ARP decoys (optional phase) | planned |

## Results

*Planned.* This table is filled in Phase 6, from 30 runs of each attack in the lab, compared with `arpwatch`, plus a false-alert rate measured over 24 to 48 hours on a real network.

| Attack | ATT&CK | Detected (95% CI) | Median / p95 latency | Time to protection |
| --- | --- | --- | --- | --- |
| ARP spoofing | T1557.002 | — | — | — |
| Rogue DHCP | T1557.003 | — | — | — |
| LLMNR poisoning | T1557.001 | — | — | — |
| DNS spoofing | T1557 | — | — | — |
| TLS interception | T1557 | — | — | — |
| SSL stripping | T1557 | — | — | — |

## Quick start

*Commands marked [planned] work only once that phase is finished.*

```bash
# Requirements: Linux (or WSL2) with the WireGuard kernel module, Python 3.12, uv, Docker
make venv && make check            # lint, types, unit tests
make test-integration-docker       # real WireGuard in network namespaces (needs Docker)
sudo .venv/bin/netguard --state-dir /var/lib/netguard server init --endpoint <PUBLIC_IP>:51820
sudo .venv/bin/netguard --state-dir /var/lib/netguard server up --forward --wan eth0
sudo .venv/bin/netguard --state-dir /var/lib/netguard peer add phone   # config + QR code
docker compose up -d dns           # DNSentinel                                [planned]
uv run netguard test leaks         # canary DNS leak test                      [planned]
uv run netguard detect run         # start the MITM detector                   [planned]
make lab-up && make lab-run SCENARIO=arp_spoof_gateway N=30                   # [planned]
```

## Documentation

- [Phase-wise implementation plan](docs/planning/NetGuard%20Phase-wise%20Implementation%20Plan.md): what gets built and in what order
- [Day-by-day working plan](docs/planning/daily-plan/README.md): 88 sessions with steps, code sketches and checks
- [VPN fundamentals](docs/planning/VPN%20Fundamentals%20(From%20Zero).md): what a tunnel is, routing, NAT, the crypto, leaks, and a toy tunnel to build
- [Learning path](docs/planning/NetGuard%20Learning%20Path%20(Theory%20and%20Resources).md): the theory and the hands-on exercises for each phase
- `docs/notes/`: design notes written during the build

## Safety and legal

NetGuard includes attack tooling (Bettercap, Responder, mitmproxy, rogue DHCP) for its **isolated** test lab. The lab's Docker networks have no route to the internet or to your LAN. Run attacks only against machines you own or are explicitly authorised to test. Unauthorised interception is an offence in most jurisdictions, including India under the IT Act. This is general information, not legal advice.

The dashboard shows your network's weaknesses, so it binds to `127.0.0.1` with a token and must never face the internet.

## Licence

To be decided.
