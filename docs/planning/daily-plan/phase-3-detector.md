# Phase 3: MITM detector (Weeks 7–13, Days 25–52)

**Phase goal.** Detect each attack from the lab within seconds, with a false-alert rate you have measured, not guessed.
**Phase done when.** Every detector has replay tests and a live catch, and the 24-hour false-alert count is in the README.

This is the longest phase and the core of the security half. Its order is: theory and exercises (Week 7), the framework (Week 8), then one detector family at a time, each finished with a replay test and a live catch before the next one starts.

**Rules for every detector**
- **Time is an argument.** Use `pkt.time` for packets and the `now` passed to `tick()` for probes. Never call `time.time()` in detector logic.
- **Every alert has a benign twin.** For each alert rule, name the benign event that could set it off, and keep a pcap of that event as a false-positive test.
- **Probes are polite.** Active probes run every few minutes, with jitter, and never send anything that changes state on the network, such as a DHCP REQUEST.

---

## Week 7: Theory and exercises (Learning Path, Phase 3)

### Day 25: ARP in depth, and poisoning by hand

**Study.** RFC 826, RFC 5227 (address conflict detection), the Linux neighbour states, and the legitimate reasons a MAC changes (DHCP lease, VRRP or HSRP failover, NIC swap).
**Exercise.** Use three namespaces on one bridge (`victim`, `gw`, `attacker`). From `attacker`, send forged `is-at` replies with Scapy (`sendp(Ether()/ARP(op=2, psrc=gw_ip, hwsrc=attacker_mac, pdst=victim_ip), loop=1, inter=1)`), and watch `ip -n victim neigh` move through `REACHABLE`, `STALE` and the poisoned state. Save `scripts/lab/three-ns.sh`, because Weeks 8 to 10 reuse it.
**Check.** A note listing the three most visible artefacts of ARP spoofing, and their benign twins.

### Day 26: DHCP and rogue servers

**Study.** RFC 2131, the DORA exchange, options 3, 6, 15, 54 and 119, and why DHCP snooping exists.
**Exercise.** Run `dnsmasq` as the real DHCP server in `gw` and a second `dnsmasq` in `attacker`, with a different router and DNS. Run `dhclient -v` in `victim` several times and see which offer wins. **Capture fixtures:** a normal renewal, a full DORA, and a reboot of the real server (`tests/fixtures/pcap/benign/dhcp_*.pcap`), plus the rogue race (`attack/rogue_dhcp.pcap`).
**Check.** Five pcaps saved, each with a one-line README entry in `tests/fixtures/pcap/INDEX.md`.

### Day 27: IPv6 ND and local name resolution

**Study.** RFC 4861 (router advertisements, SLAAC), RA Guard (RFC 6105), how `mitm6` works, LLMNR (RFC 4795), mDNS (RFC 6762) and NBT-NS.
**Exercise.** Send a rogue RA from `attacker` with Scapy (`IPv6(dst="ff02::1")/ICMPv6ND_RA()/ICMPv6NDOptPrefixInfo(prefix="2001:db8:bad::", prefixlen=64)`), and see `victim` pick up an address. Capture it to `attack/rogue_ra.pcap`. Write a 15-line LLMNR responder that answers any name, so you understand the poisoner you are about to detect.
**Check.** The pcap and responder script are saved, and a note explains why a canary name gives almost no false positives.

### Day 28: TLS interception, CT, HSTS and detection theory

**Study.** TLS 1.3 (what a client sees behind a proxy with a trusted local CA), CT and SCTs, HSTS and preload, Marlinspike's SSL stripping, JA3S and JA4S, and Axelsson's base-rate paper.
**Exercise.** Run `mitmproxy` with its CA trusted in `victim`. Compare one site's leaf SPKI hash, its issuer and its embedded SCTs with and without the proxy. Request an HSTS-preloaded site over `http://` with and without the proxy.
**Check.** A table in `docs/notes/28-tls.md` with the fields that changed under interception. These become the TLS detector's signals.

---

## Week 8: The framework

### Day 29: Detector base class and the shared sniffer

**Code sketch** (`src/netguard/detector/base.py`):

```python
class Detector(ABC):
    name: ClassVar[str]
    bpf: ClassVar[str | None] = None  # None: probe-only, no packets wanted

    def __init__(self, ctx: DetectorContext) -> None:
        self.ctx = ctx  # profile, baseline store, emit sink, config

    def on_packet(self, pkt: Packet) -> None: ...  # passive; must be fast
    def tick(self, now: float) -> None: ...  # active probes and timers

    def emit(self, kind: str, severity: Severity, subject: str, **detail: Any) -> None:
        self.ctx.sink(
            Event(
                source=Source.DETECTOR,
                kind=kind,
                severity=severity,
                subject=subject,
                detail={"detector": self.name, **detail},
            )
        )
```

**Sniffer** (`detector/sniffer.py`): join every detector's `bpf` into `(a) or (b) or ...`, run `scapy.sniff(iface=..., filter=..., store=False, prn=dispatch)` in a thread, and pass packets to the main loop through a bounded `queue.Queue` (drop and count when it is full). `dispatch` sends each packet only to detectors whose layer it contains.

**Privileges.** Run with capabilities, not as root: `sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f .venv/bin/python)` for development, and `AmbientCapabilities=` in the systemd unit later.

**Check.** A trivial `LogArpDetector` prints ARP packets live on `three-ns.sh`, and `getpcaps` shows the process without full root.

### Day 30: Baselines and network profiles

**Goal.** Trust is learned per network and stored per network.

**Steps**
- `detector/profile.py` fingerprints the current network as `sha256(gateway_ip, gateway_mac, ssid or "wired", dhcp_server_id)`, and maps it to a profile name (`home`, `office`, or `unknown-<8 hex>`).
- `detector/baseline.py` is a SQLite table `baseline(profile, key, value, first_seen, last_seen, confirmed)`, holding keys such as `gw_mac`, `dhcp_server`, `dns_servers`, `ra_source` and `tls_pin:<host>`.
- **Learning mode.** A new profile learns for N minutes (default 10) and then freezes. Only the CLI `netguard baseline confirm|reset PROFILE` changes a frozen baseline. An `unknown-*` profile **never** inherits from another profile.

**Check.** Unit tests: the same network gives the same profile, a changed gateway MAC gives a different profile, and a frozen baseline cannot be changed by detector code.

### Day 31: The pcap replay harness

**Goal.** One pattern for every detector test.

**Code sketch** (`tests/replay/harness.py`):

```python
def replay(
    detector_cls: type[Detector], pcap: Path, *, baseline: dict[str, str], tick_every: float = 1.0
) -> list[Event]:
    events: list[Event] = []
    ctx = DetectorContext.for_test(baseline=baseline, sink=events.append)
    det = detector_cls(ctx)
    next_tick = None
    for pkt in rdpcap(str(pcap)):
        t = float(pkt.time)
        next_tick = t if next_tick is None else next_tick
        while next_tick <= t:  # ticks follow the capture's clock
            det.tick(next_tick)
            next_tick += tick_every
        det.on_packet(pkt)
    return events
```

Active probes cannot run during a replay, so `DetectorContext.for_test` provides a `FakeProber` that returns recorded answers (for example "two MACs answered for the gateway").

**Check.** A test replays a Day 25 pcap through `LogArpDetector` and asserts on the count. The harness works.

### Day 32: ARP detector, the passive rules

**Rules** (`detector/arp.py`):
1. **MAC changed for a known IP.** Severity is high for the gateway IP and medium for others.
2. **One MAC claims many IPs.** More than 3 IPs within 60 s gives medium (proxy ARP is the benign twin, so allow-list it per profile).
3. **Gratuitous ARP burst.** More than 5 within 10 s for the same IP gives medium.
4. **Unsolicited reply.** An `is-at` with no matching `who-has` within the previous 2 s. Low on its own, but it adds to correlation.

```python
def on_packet(self, pkt: Packet) -> None:
    arp = pkt[ARP]
    if arp.op != 2:  # track who-has for rule 4
        self._requests[(arp.psrc, arp.pdst)] = float(pkt.time)
        return
    known = self.ctx.baseline.get(f"mac:{arp.psrc}") or self._seen.get(arp.psrc)
    if known and known != arp.hwsrc and not self._recent_dhcp_ack(arp.psrc, arp.hwsrc, pkt.time):
        sev = Severity.HIGH if arp.psrc == self.ctx.gateway_ip else Severity.MEDIUM
        self.emit("arp_mac_changed", sev, arp.psrc, old=known, new=arp.hwsrc)
    self._seen[arp.psrc] = arp.hwsrc
```

**Check.** Replaying `attack/arp_spoof.pcap` gives `arp_mac_changed` high for the gateway, and the benign DHCP pcaps from Day 26 give no events.

---

## Week 9: ARP completed, DHCP and RA

### Day 33: Active gateway check and DHCP correlation

- **Active check** (in `tick`, every 60 s with ±10 s jitter): `ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=gw), timeout=2, multi=True, iface=iface, verbose=False)`. More than one distinct `hwsrc` means `arp_gateway_conflict`, high.
- **Correlation.** The ARP detector subscribes to DHCP ACKs (add `udp and port 67` to its BPF). An ACK that assigns IP X to MAC Y within 30 s explains a later X→Y change, so it is not an alert.

**Check.** A unit test with `FakeProber` returning two MACs gives a conflict event. A crafted pcap containing an ACK followed by a MAC change gives no event.

### Day 34: ARP replay suite and the first live catch

**Steps**
- Turn every ARP fixture into a parametrised test: `(pcap, expected kinds)`, with `[]` for benign pcaps.
- **Live catch.** Run the detector in `victim` on `three-ns.sh`, then spoof from `attacker` with your Day 25 script. Record the time from the first forged packet to the alert.
- Start `docs/results/live-catches.md`: one row per detector, with date, setup and latency.

**Check.** The replay suite is green, and the first row of `live-catches.md` is filled in.

### Day 35: Rogue DHCP, the active probe

```python
from scapy.all import BOOTP, DHCP, IP, UDP, Ether, conf, mac2str, srp, RandMAC

conf.checkIPaddr = False  # offers come back to a broadcast address


def probe_dhcp(iface: str, timeout: float = 3.0) -> list[Offer]:
    mac = str(RandMAC("02:00:00:*:*:*"))  # locally administered and random
    xid = secrets.randbits(32)
    disc = (
        Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(chaddr=mac2str(mac), xid=xid, flags=0x8000)
        / DHCP(options=[("message-type", "discover"), "end"])
    )
    ans, _ = srp(disc, iface=iface, multi=True, timeout=timeout, verbose=False)
    return [Offer.from_packet(r) for _, r in ans if r[BOOTP].xid == xid]
```

Only DISCOVER is ever sent, never REQUEST, so the probe cannot take a lease from the pool. It runs every 5 minutes.

**Check.** In `three-ns.sh`, with the rogue `dnsmasq` running, the probe returns two offers with different `server_id` values.

### Day 36: DHCP baseline comparison and the RA detector

- `DhcpDetector.tick`: compare each offer's `server_id` (option 54), router (option 3) and DNS (option 6) with the baseline. An unknown server gives `rogue_dhcp_server`, high. A known server offering a different router or DNS gives medium.
- **Passive DHCP.** OFFER and ACK packets seen on the wire from an unknown server raise the same alert (BPF `udp and (port 67 or port 68)`).
- **RA detector.** BPF `icmp6 and ip6[40] == 134`. An RA whose link-local source is not the baseline `ra_source` gives `rogue_router_advertisement`, high. If the profile has **no** IPv6 at all, any RA gives high (this is the `mitm6` case).

**Check.** Replay tests pass for `rogue_dhcp.pcap`, `rogue_ra.pcap` and the benign DHCP set, and the live catches are recorded.

---

## Week 10: Name-resolution poisoning and DNS consistency

### Day 37: LLMNR and mDNS canary probes

**Goal.** A probe with almost no false positives that needs no root.

```python
def probe_llmnr(timeout: float = 2.0) -> list[str]:
    name = f"ng{secrets.token_hex(5)}"  # cannot exist on any network
    q = dns.message.make_query(name, "A")  # LLMNR uses the DNS wire format
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(q.to_wire(), ("224.0.0.252", 5355))
        responders = []
        with contextlib.suppress(TimeoutError):
            while True:
                _, (addr, _) = s.recvfrom(2048)
                responders.append(addr)
    return responders  # any answer at all is a poisoner
```

Do the same for mDNS (`<name>.local`, group `224.0.0.251:5353`, with the unicast-response bit set so replies come back to your socket), and for NBT-NS if you want it. Any responder gives `llmnr_poisoning` or `mdns_poisoning`, high, with the responder's address and MAC.

**Check.** Unit tests use a fake socket. Run on your real network, the probe returns `[]`.

### Day 38: Live catch with Responder, and replay tests

- Run Responder (or your Day 27 script) in `attacker`. The probe in `victim` must catch it. Record the latency.
- Capture the exchange to `attack/llmnr_poison.pcap`. For a probe-based detector, the replay test feeds the recorded answer through `FakeProber`.

**Check.** The live catch is recorded, and the tests are green.

### Day 39: DNS consistency, the collection side

**Steps**
- `detector/dnscheck.py`: a canary list in config, around 20 popular domains plus your bank and email providers.
- For each name, collect answers from (a) the local resolver (from DHCP or the system), (b) DoH to two providers (`dns.query.https(q, "https://cloudflare-dns.com/dns-query")` and Quad9), and (c) the tunnel path, meaning DNSentinel when the VPN is up.
- Store each sample as `(name, path, addresses, ttl, ts)`.

**Check.** One run of `netguard detect dns-once` prints a comparison table for the canary list.

### Day 40: DNS consistency, the decision side

**Comparing without false alarms from CDNs**
- Map each address to its ASN with a local `ip2asn` TSV (iptoasn.com, refreshed weekly), so no lookup leaks.
- **Tampering** means the local answer's ASN appears in **none** of the DoH or tunnel answers' ASNs **and** the address is not in the CDN allow-list. Severity is medium, or high when the answer is a private (RFC 1918) address for a public name.
- A TTL that is much lower than the DoH TTL counts only as a supporting signal.
- Add correlation: when DNS tampering is seen together with a rogue DHCP DNS server, the DHCP detector's subject goes into the alert detail.

**Tests.** Use recorded sample sets for a CDN that returns different edges (no alert), a forged answer (alert) and an RFC 1918 answer (high).

**Check.** A `dns.spoof` run from Bettercap (or a `dnsmasq --address=/bank.example/172.30.0.66`) in the lab is caught, and the CDN fixtures stay quiet.

---

## Week 11: TLS, SSL stripping and the server agent

### Day 41: The server agent, version 0 (the vantage view)

**Goal.** A trusted second opinion from EC2.

**Steps**
- `src/netguard/agent/app.py` is a FastAPI app bound to `10.8.0.1:{agent_port}` with a bearer token. It has `GET /view/tls?host=` (the SPKI pin, issuer and SCT count as EC2 sees them) and `GET /view/dns?name=` (EC2's answers).
- **How the detector reaches it when the VPN is off.** Through the agent's public HTTPS port, with **your own self-signed certificate pinned in the detector config**. An attacker on the LAN cannot fake the comparison, because they cannot present that certificate. When the VPN is on, use the tunnel address.

**Check.** From your laptop, `curl --cacert agent.pem -H "Authorization: Bearer ..."` returns a TLS view of `github.com`, and a request without the token gets 401.

### Day 42: TLS pins and history

```python
def fetch_tls_view(host: str, port: int = 443) -> TlsView:
    ctx = ssl.create_default_context()
    verified = True
    try:
        der = _get_leaf(host, port, ctx)
    except ssl.SSLCertVerificationError:
        verified = False  # a signal in itself
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        der = _get_leaf(host, port, ctx)
    cert = x509.load_der_x509_certificate(der)
    spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return TlsView(
        host=host,
        spki_sha256=b64(sha256(spki)),
        issuer=cert.issuer.rfc4514_string(),
        aki=_aki(cert),
        scts=_sct_count(cert),
        verified=verified,
    )
```

Python 3.12 only exposes the leaf certificate. Record the issuer DN and the Authority Key Identifier (AKI) as the chain signal. (Python 3.13 adds `SSLSocket.get_verified_chain()`, so note that as an upgrade path.) Keep the history per host and per profile.

**Check.** The views for 10 watchlist hosts are stored, and repeated runs are stable.

### Day 43: TLS decision rules

**Rules**
- **The local view differs from EC2** in issuer or AKI: `tls_interception`, high. This is the main signal, because a proxy with a trusted CA passes verification but cannot reproduce the real issuer.
- **The local leaf SPKI differs from EC2 but the issuer matches**: low. Some CDNs serve different keys from different edges.
- **Verification failed** locally but passed on EC2: high.
- **No SCTs** on the leaf while EC2's leaf has them: medium. Public CAs embed SCTs, and `mitmproxy`'s CA does not.
- **History-only change** (no EC2 view available): low, and it adds to correlation only.

**Check.** A live catch with `mitmproxy` and its CA trusted in `victim` gives `tls_interception`. Ten normal runs give no alerts.

### Day 44: SSL-strip check

- Build a watchlist of HSTS-preloaded hosts, checked against hstspreload.org when you build it.
- `httpx.get(f"http://{host}/", follow_redirects=False, timeout=5)`: a 301, 302, 307 or 308 to `https://` is fine. A **200 with HTML** means `ssl_strip`, high. Record the status and the `Location` header.
- Include the EC2 view of the same request, so a host that really does serve plain HTTP cannot raise a false alert.

**Check.** A live catch with Bettercap's `hstshijack` caplet (or your own small stripping proxy in `attacker`) is recorded. Remember that the lab "internet" in Phase 6 will need a fake HSTS site, so note that.

---

## Week 12: The engine and the daemon

### Day 45: Incidents, deduplication and correlation

**Goal.** Raw events become incidents a human can act on.

- **Deduplication.** The key is `(kind, subject)`, with a cooldown of 300 s by default. Repeats inside the cooldown increase `incident.count` instead of creating new incidents.
- **Correlation.** Within a 120 s window per profile, an ARP flip plus a rogue DHCP offer, or rogue DHCP plus DNS tampering, raises the incident to high (critical if three families agree). Put the rules in a small table, not in `if` chains:

```python
CORRELATIONS = [
    ({"arp_mac_changed", "rogue_dhcp_server"}, Severity.HIGH),
    ({"rogue_dhcp_server", "dns_tampering"}, Severity.HIGH),
    ({"arp_gateway_conflict", "tls_interception"}, Severity.CRITICAL),
]
```

- An incident record holds its id, kinds, subjects, the first and last timestamps, its severity, and the ids of its events (for the evidence view in Phase 5).

**Check.** Unit tests cover each correlation rule and the cooldown edges (299 s and 301 s).

### Day 46: Engine property tests

Use `hypothesis` to generate random event streams and check that:
- an incident's severity is never lower than the highest severity among its events;
- no two open incidents share a `(kind, subject)` key;
- the output is the same if events with equal timestamps arrive in a different order.

**Check.** The property tests pass with `max_examples=500`.

### Day 47: The `netguard detect run` daemon

- It wires together the profile, the baseline, all detectors, the sniffer, the tick loop (1 s), the engine, and `events.publish`.
- `detector.toml` turns each detector on or off and sets intervals.
- It shuts down cleanly on SIGTERM, reloads its config on SIGHUP, and counts dropped packets in its own stats.
- Add `deploy/systemd/netguard-detector.service` with `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN` and `User=netguard`.

**Check.** On `three-ns.sh`, running each attack in turn gives the right incidents with one daemon running.

### Day 48: Start the 24-hour live run

- Run the daemon on your real home network (laptop or Pi) for at least 24 hours. Log the raw events and incidents, plus `stats` every 10 minutes.
- Spend the rest of the session on clean-up: docstrings, and filling gaps in `tests/fixtures/pcap/INDEX.md`.

**Check.** The run has started, and you have confirmed it is still writing an hour later.

---

## Week 13: Measure, tune, document

### Day 49: Analyse the live run

- Write `scripts/eval/fa_rate.py`: alerts per hour by detector and by severity, plus a list of distinct incidents.
- For every alert, decide whether it was real or false. For each false one, find the cause and **capture it as a benign pcap** before you change any code.

**Check.** A table of false alerts per hour per detector, with each false alert explained.

### Day 50: Tune, and run again

- Fix the false-positive causes, each fix with a regression test made from the captured pcap.
- Start a second 24-hour run.

**Check.** The new benign fixtures are in the replay suite, and the second run has started.

### Day 51: Stretch or buffer

Choose one, and only if Days 25 to 50 are all done: **JA3S/JA4S comparison** between the local path and the tunnel path, or **latency and TTL shift to the gateway**. Otherwise it is a buffer day. Evil-twin detection stays stretch, because it needs a Wi-Fi adapter that supports monitor mode.

### Day 52: Write it up, and the phase check

- Put the second run's false-alert numbers in the README's results section (a "Phase 3 preliminary" row).
- Write a `docs/notes/detectors.md` table with one row per detector: signal, benign twin, severity, probe interval and test fixtures.
- Fill in the resume line.

**Check.** Every detector has replay tests and a live catch in `live-catches.md`, and the 24-hour count is in the README. **Phase 3 is done.**
