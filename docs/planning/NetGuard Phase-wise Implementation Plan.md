# NetGuard: Phase-wise Implementation Plan

Dec 9, 2026 · @Dhruv

## Overview

NetGuard is a WireGuard VPN with a built-in MITM detector, a decoy honeypot and DNSentinel as its DNS engine, all reporting into one dashboard. The VPN and the detector are the product. DNSentinel is vendored into the repo and adapted to fit them, never the other way round.

At about 8 to 10 hours a week the full plan is roughly 19 weeks, but every phase ends in a working demo, so stopping after any phase still leaves something you can put on a resume.

**The five parts**

- **vpn/**: WireGuard server, a Python peer manager (keys, IP allocation, configs, QR codes, live revocation), a client kill switch and automated leak tests.
- **detector/**: watches the local network for ARP spoofing, rogue DHCP and router advertisements, LLMNR/mDNS poisoning, DNS tampering, TLS certificate changes and SSL stripping.
- **dns/**: DNSentinel, the recursive resolver every VPN peer uses. Its tunnelling, DGA and forged-reply alerts join the same event stream.
- **honeypot/**: decoy services whose every interaction becomes an event.
- **events/ and dashboard/**: one event format and one UI for all of the above.

**Ground rules**

1. NetGuard's design follows what a VPN and a MITM detector need. DNSentinel's internals never shape it.
2. Every DNSentinel change lives on a `netguard` branch in its own repo and stays small enough to merge back, so DNSentinel remains a standalone project.
3. L2 attacks (ARP, DHCP, rogue AP) can only be seen from inside the LAN. The detector therefore runs on your laptop or a Raspberry Pi, and an EC2 instance serves only as the VPN endpoint and as a trusted vantage point for comparing DNS and TLS answers.
4. Anything that is not built is marked stretch in the plan, so the resume claims only what exists.

## DNSentinel changes

DNSentinel needs one small C++ change, one small Python change and some packaging. Everything else NetGuard needs already exists. This was checked against the `dns-tunneling` branch (commit 8ec622e), where ctest reports 438 tests with no failures (one, the IPv6 listener test, is skipped).

| NetGuard needs | DNSentinel today | Change |
| --- | --- | --- |
| Alerts in the shared event format | `analyzer.live` writes alert JSON lines to stdout or to a file given by `--alerts` | Add an `--envelope` flag that adds `source`, `severity` and `ts` fields (about 20 lines of Python) |
| A live feed of queries | Unix socket, one JSON line per answered query, 4 MB buffer per reader | None. Peer names come from mapping the `client` IP in NetGuard |
| Block a domain for one client | `add_rule`, `remove_rule`, `list_rules` and `ping` commands, per client, with a TTL | None |
| Strict mode when the detector fires | `ml.dga.mode` (monitor or enforce) is read from config at startup only; SIGHUP reloads lists only | Add a `set_mode` command in `core/server/rule_commands.cpp`. This is the only C++ change |
| Serve only VPN peers | `listen.udp` takes an address and port; the default allow list already covers `10.0.0.0/8` | None. Config sets `10.8.0.1:53` and allows `10.8.0.0/24` |
| Packaging | Dockerfiles in `lab/images/dnsentinel` and `lab/images/analyzer` | Reuse them in NetGuard's compose file and add a config template |
| Metrics | Prometheus endpoint on `127.0.0.1:9153` | None. The dashboard scrapes it |

Two details to plan for. The event socket is created with mode 0600, so whatever sends commands must run as the resolver's user, or you add a group-readable option. And before vendoring, merge the single extra commits on `dashboard-development` and `pranav` into DNSentinel's main line, so the copy in `dns/` is the full project.

Every patch is listed in `dns/PATCHES.md` with the reason and the upstream commit, so the vendored copy never drifts silently.

## Phase 0: Skeleton (about 1 week)

**Goal.** A repo where every later phase has an obvious home, CI is green, and DNSentinel builds inside it.

**Build**

- The directory layout from the overview (the Python parts live in a netguard package, so vpn/ means netguard/vpn/), Python 3.12, `pytest`, `ruff`, `mypy`, and a GitHub Actions workflow.
- `events/`: schema v1 as a pydantic model with the fields `ts`, `source` (vpn, detector, dns, honeypot), `kind` (for example `arp_spoof`, `peer_added`, `tunnel`), `severity` (info to critical), `subject` (peer name, IP or MAC) and `detail` (free-form object). An `EventBus` class publishes to an append-only JSONL file and fans out over a Unix socket.
- Merge DNSentinel's side branches, create the `netguard` branch, then vendor it into `dns/` with `git subtree`. A subtree keeps the clone self-contained, unlike a submodule.
- A CI job that builds `dns/` with CMake and Ninja and runs its ctest suite.

**Done when.** `make test` is green, and `docker compose up dns` answers a query from the host.

**Learn first.** The Noise and WireGuard items under Phase 0 and 1 in the Learning Path.

## Phase 1: VPN core (about 2 weeks)

**Goal.** A phone scans a QR code, joins your VPN and browses through it. Revoking the peer cuts it off within seconds.

**Build**

- `vpn/keys.py`: X25519 key pairs and optional pre-shared keys, produced the way WireGuard expects (32 bytes, clamped, base64). Use the `cryptography` library, and check your output against `wg genkey` and `wg pubkey` in a test.
- `vpn/wg.py`: a thin wrapper over the `wg` and `ip` tools using `subprocess` with argument lists and no shell. Add peers live with `wg set` so existing sessions never drop. Later, swap it for `pyroute2`, which speaks to the kernel over netlink.
- `vpn/peers.py`: a SQLite store of peers (name, public key, tunnel IP, created, revoked) and an allocator that hands out addresses from `10.8.0.0/24`. Render the server `wg0.conf` and each client config from templates, and make QR codes with the `qrcode` package.
- `vpn/cli.py`: `netguard peer add`, `list`, `revoke` and `qr`. A FastAPI layer comes in Phase 5.
- Events: `peer_added`, `peer_revoked`, and `handshake`, read from `wg show wg0 latest-handshakes`.
- Server packaging: a Docker image with `NET_ADMIN`, plus a plain `systemd` unit for the Raspberry Pi.

**Where it runs.** The kernel WireGuard module is needed, which Linux, a Raspberry Pi and EC2 all have. Docker Desktop on Windows or macOS usually does not, so use `wireguard-go` there or develop against a small EC2 instance on your credits.

**Tests**

- Unit: IP allocation, config rendering against golden files, key format.
- Integration: two network namespaces joined by a veth pair on one machine. The server sits in one, the client in the other, and a ping must cross the tunnel. It needs root and the module, so it skips itself when they are missing.

**Done when.** A real phone connects by QR, `peer revoke` ends its session, and the namespace test passes in CI or locally.

**Resume line.** Built a WireGuard VPN service with automated peer lifecycle (key generation, address allocation, live revocation) and namespace-based integration tests.

## Phase 2: DNS in the tunnel and the kill switch (about 2 weeks)

**Goal.** Every peer's DNS goes through DNSentinel inside the tunnel, and nothing leaks when the tunnel drops.

**Build**

- **Resolver wiring.** A DNSentinel config template that listens on `10.8.0.1:53` (UDP and TCP) and allows only `10.8.0.0/24`. Client configs get `DNS = 10.8.0.1`. The compose file starts DNSentinel with the Prometheus endpoint bound to localhost.
- **Server hardening.** nftables rules for forwarding and NAT masquerade, reverse-path filtering, MSS clamping, MTU 1420, and peer isolation so peers cannot reach each other unless allowed. Decide on IPv6 explicitly: route it through the tunnel or block it, because an unhandled IPv6 path is the classic leak.
- **Client kill switch.** `netguard-client` generates an nftables ruleset with a default-drop output policy. It allows only loopback, the `wg` interface, the UDP endpoint and what DHCP needs, so a dropped tunnel means no traffic at all. Apply and remove it from the client config's `PostUp` and `PreDown`.
- **Leak tests.** `netguard test leaks` sends a canary lookup with a random name, then checks three things: the name shows up on DNSentinel's event socket with the peer's tunnel IP, no DNS packet leaves the physical interface (Scapy sniffing `eth0`), and the same holds for IPv6.
- **Peer attribution.** The peer manager exposes an IP-to-name map, so DNS events and alerts say which device caused them.

**Tests.** Run the leak test inside the namespace setup from Phase 1, once with the tunnel up and once after taking the `wg` link down.

**Done when.** The leak test passes with the tunnel up, and a packet capture on the physical link shows zero cleartext traffic after the tunnel is cut.

**Resume line.** Implemented an nftables kill switch and automated DNS-leak verification using canary queries observed at the resolver.

## Phase 3: MITM detector (about 5 weeks)

**Goal.** Detect each attack from the lab (Phase 6) within seconds, with a false-alert rate you have measured, not guessed.

**Framework.** Each detector is a plugin class with `on_packet`, `tick` and `emit`. A shared sniffer based on Scapy's `sniff(store=False)` with BPF filters feeds them, and it needs `CAP_NET_RAW`. Baselines (known gateway MAC, known DHCP server, known TLS pins) persist in SQLite and are tied to a **network profile**, such as home, so an untrusted café network does not inherit home trust.

**Detectors, in build order**

1. **ARP.** Keep an IP-to-MAC table and flag a changed MAC for a known IP, one MAC claiming many IPs, gratuitous ARP bursts, and replies nobody requested. Add an active check: ARP-request the gateway and treat more than one distinct responder as a conflict. Correlate with DHCP ACKs so a legitimate lease change or router failover is not an alert.
2. **Rogue DHCP and IPv6.** Send a DISCOVER from a random MAC and collect OFFERs for three seconds. Compare each server identifier, gateway (option 3) and DNS (option 6) with the baseline. For IPv6, flag router advertisements (ICMPv6 type 134) from an unexpected link-local source.
3. **Name-resolution poisoning.** Send an LLMNR and an mDNS query for a random name that cannot exist. Any answer proves a poisoner such as Responder is on the link, with almost no false positives.
4. **DNS consistency.** For a canary list, compare the local resolver's answers with DNS-over-HTTPS to two providers and with the answers seen through the tunnel. Compare by network prefix or ASN and by TTL, so CDN variation is not an alert.
5. **TLS and SSL stripping.** For a watchlist, record the leaf certificate's public-key hash and issuer chain. Compare it with your own history and with the view from EC2. A mismatch between the local and EC2 views means interception. Also request `http://` for HSTS-preloaded sites and alert if you get a plain 200 instead of an upgrade. Check that certificates carry embedded Certificate Transparency SCTs.

**Stretch.** Compare JA3S or JA4S server-hello fingerprints between the local and tunnel paths to spot TLS-intercepting proxies. Detect an evil-twin access point (same SSID, new BSSID or security) with a monitor-mode adapter. Flag latency and TTL shifts to the gateway.

**Engine.** Events become incidents: dedupe with cooldowns, then raise severity on correlation (an ARP flip plus a rogue DHCP offer is high, either alone is medium).

**Tests**

- Record each lab attack as a pcap and replay it through the detector with `rdpcap`. These tests are deterministic and run in CI.
- Replay benign pcaps too: DHCP renewals, router reboots, VPN on and off. They are your false-positive tests.
- Run live for 24 hours on your own network and count alerts per hour.

**Done when.** Every detector has replay tests and a live catch, and the 24-hour false-alert count is in the README.

**Resume line.** Built a multi-signal MITM detector (ARP, rogue DHCP and RA, LLMNR poisoning, DNS and TLS consistency, SSL-strip checks) with pcap-replay regression tests and a measured false-alert rate.

## Phase 4: Control loop (about 2 weeks)

**Goal.** When the detector sees an attack, the VPN engages and DNSentinel tightens by itself, and the system settles back when the attack ends.

**Build**

- **Controller.** A small service that subscribes to the event bus and runs a state machine per network profile: `NORMAL`, `SUSPECT`, `UNDER_ATTACK`, `RECOVERING`.
- **Transitions with hysteresis.** One high event, or two medium events within 60 seconds, moves to `UNDER_ATTACK`. Returning to `NORMAL` needs a quiet period (start at 5 minutes), so a flapping attacker cannot toggle the VPN on and off.
- **Actions, all idempotent.** Bring up the tunnel and the kill switch on the client. Send DNSentinel `set_mode` to switch DGA to enforce, and add per-client rules if a tunnelling alert is involved. Send a desktop or webhook notification. Write an incident record.
- **Safety.** A dry-run mode that only logs what it would do, a manual override, and an audit log of every action with the event that caused it.
- **DNSentinel patches.** The `set_mode` command and the `--envelope` flag from the changes table, with C++ and Python tests in the DNSentinel repo.

**Tests.** Feed recorded event sequences to the state machine. Use `hypothesis` to check two properties: it never oscillates faster than the quiet period, and it always returns to `NORMAL` once events stop.

**Done when.** In the lab, an ARP-spoofing run triggers the VPN within a time you measure and report, and the attacker's capture afterwards shows only WireGuard ciphertext.

**Resume line.** Designed an event-driven response controller (state machine with hysteresis) that automatically engages a VPN kill switch and hardens a DNS gateway when a MITM attack is detected.

## Phase 5: Dashboard (about 2 weeks)

**Goal.** One screen shows network state, VPN peers, alerts with their evidence, and DNS activity, updating live.

**Build**

- **Start from your code.** Take the React and FastAPI dashboard on DNSentinel's `dashboard-development` branch. It currently runs on labelled sample data in SQLite, so the work is replacing `sample_data.py` with real sources.
- **Ingestion.** A service tails the event JSONL file and the DNSentinel alert file into SQLite, and the backend scrapes DNSentinel's Prometheus endpoint.
- **API.** The existing REST routes plus a Server-Sent Events stream for live alerts.
- **Pages.** Overview (current state from the controller), Peers (from the peer manager, with last handshake), Alerts (evidence and timeline), DNS (queries, blocks, tunnelling and DGA alerts), Incidents (what the controller did and why).
- **Security.** Bind to `127.0.0.1` with a token. This tool shows your network's weaknesses, so it never faces the internet.

**Tests.** `pytest` with `httpx` for the API, and Playwright end to end against a seeded event file. DNSentinel already uses Playwright, so the tooling is familiar.

**Done when.** Running a lab attack shows the alert, the state change and the VPN engaging in the UI without a page refresh.

**Resume line.** Built a real-time security dashboard (React, FastAPI, SSE) unifying VPN, MITM-detection and DNS-gateway telemetry.

## Phase 6: Attack lab, evaluation and demo (about 3 weeks)

**Goal.** Repeatable attacks, measured results against a baseline, and a five-minute demo. This phase is what an interviewer remembers.

**Lab**

- A Docker Compose network with `victim`, `gateway` and `attacker` containers on one user-defined bridge, so ARP and DHCP behave like a real LAN. The attacker gets `NET_ADMIN` and `NET_RAW`.
- Scenarios, each a YAML file with a start command, duration and expected detector: ARP spoofing (Bettercap), DNS spoofing (Bettercap), rogue DHCP (`dnsmasq`), SSL stripping (Bettercap's HSTS hijack caplet), TLS interception (`mitmproxy` with its own CA), and LLMNR poisoning (Responder).
- A runner that starts a scenario, records when the first alert fires, stops the attack and writes a metrics JSON file.

**Evaluation method**

- Run each attack 30 times. Report the detection rate and detection latency (median and 95th percentile) per detector.
- False alerts per hour on 24 to 48 hours of your own benign traffic, plus a benign scenario set (DHCP renewal, router reboot, VPN on and off).
- Compare against `arpwatch` on the ARP scenarios. A results table with a baseline is the strongest line in the README.
- Ablation: detection with and without the active probes.

**Demo script (5 minutes).** The attacker poisons the victim's ARP cache, the alert appears on the dashboard, the VPN engages and the attacker's capture turns into ciphertext. Then trigger a tunnelling domain and show DNSentinel blocking it for that peer.

**Safety.** The lab network is isolated from the internet and from other devices. Attacks run only against machines you own, and the README says so.

**Done when.** The README has the results table, an architecture diagram and a demo recording.

**Resume line.** Evaluated against six MITM attack types in a reproducible Docker lab; detected N of N runs with a median latency of X s and Y false alerts per day, compared with arpwatch.

## Phase 7: Honeypot (about 2 weeks, optional)

**Goal.** Decoy services on the LAN whose every touch is a high-signal event, because no legitimate device should ever contact them.

**Build**

- **Decoys.** Write small asyncio services for a fake SSH login (capture credentials and the first commands), a fake HTTP admin panel and a Telnet banner. Writing your own teaches the protocols. Then run Cowrie as a comparison and parse its JSON log into the same events.
- **ARP decoy.** Answer ARP for a few unused addresses, as `arpd` does. A host that probes them is scanning, and an attacker who has just poisoned the network usually scans next.
- **Containment.** Run decoys in containers with no outbound network, resource limits, and a read-only filesystem.
- **Events.** `decoy_hit` with source address, port, credentials tried, commands typed and a MITRE ATT&CK technique tag. The controller treats a decoy hit during `SUSPECT` as high severity.

**Tests.** Scripted attacker sessions against each decoy, and a check that no packet from a decoy ever leaves the isolated network.

**Done when.** A scripted intruder's commands appear on the dashboard with the ATT&CK tag, and the incident links to the earlier MITM alert.

**Resume line.** Added a deception layer (custom SSH, HTTP and ARP decoys) that feeds the same incident pipeline and raises severity when it follows a detected MITM.

## Testing, risks and resume packaging

**Testing layers.** Unit tests for pure logic (allocators, parsers, state machine). Pcap-replay tests for every detector. Namespace integration tests for the VPN, which need root and skip themselves otherwise. A Docker lab for end-to-end scenarios. Lint, types and unit tests run on every push, and the heavy lab runs on demand.

**Risks and how to handle them**

| Risk | Handling |
| --- | --- |
| Kernel WireGuard missing on Docker Desktop | Develop on Linux, the Pi or EC2; use `wireguard-go` as a fallback |
| Wi-Fi monitor mode needs special hardware | Evil-twin detection stays stretch; everything else works on wired or bridged setups |
| False alerts erode trust | Baselines per network profile, correlation before alerting, and a published false-alert rate |
| Scope creep | Phases 0 to 6 are the project; honeypot and stretch items only after a green Phase 6 |
| DNSentinel drift | Keep patches small, record each in `dns/PATCHES.md`, and merge them upstream |
| Legal and ethical | Lab isolated, own devices only, stated in the README |

**Packaging for a resume**

- README order: one-paragraph pitch, architecture diagram, demo recording, results table, quick start, then design notes.
- Two pinned repositories: DNSentinel (from-scratch recursive resolver with ML detection) and NetGuard (WireGuard VPN with MITM detection and response, using DNSentinel as its DNS engine).
- Resume bullets: use the line at the end of each finished phase and fill in the measured numbers. Claim only what is built and tested.
- A two-minute interview pitch: the problem (public Wi-Fi), the three layers (tunnel, detect, respond), one measured result, and one design decision you would defend, such as hysteresis in the controller or detecting from inside the LAN.
