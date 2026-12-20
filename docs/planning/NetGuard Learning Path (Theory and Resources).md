# NetGuard: Learning Path (Theory and Resources)

Dec 9, 2026 · @Dhruv

## How to use this

This is the theory behind each phase of the implementation plan, pitched past what you already know. It assumes RSA, ECDH, Diffie-Hellman, X.509 certificates, TCP/IP, Python and basic Linux, so none of those are explained here.

Each phase has the same four parts: what to understand, where to read it, one exercise you do by hand before writing code, and what you should be able to explain afterwards. Doing the exercise first matters. Reproducing an attack or a tunnel with plain command-line tools before coding it is what turns reading into understanding.

**Deliberately left out.** IP addressing and subnetting, what a VPN is, public-key basics, the basic TLS handshake story, and a survey of every VPN protocol. If a topic here names something you do not recognise, treat that as the signal to study it.

## Phases 0 and 1: WireGuard internals and Linux networking

**Understand**

- **The Noise Protocol Framework.** Handshake patterns and what each letter means, the chaining key and running hash, and how a pattern is built from DH operations. WireGuard uses `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`: work out what I, K and psk2 each add.
- **Handshake properties.** Forward secrecy, resistance to key-compromise impersonation, identity hiding for the initiator, replay protection by a TAI64N timestamp in the initiation, and a sliding replay window on transport packets. Rekeying happens about every two minutes.
- **Stealth and DoS handling.** The server never answers an unauthenticated packet. The MAC1 and MAC2 cookie mechanism lets it stay stateless under load.
- **Cryptokey routing.** `AllowedIPs` is both the routing table and the access list. A decrypted packet is accepted only if its source address matches that peer's `AllowedIPs`, which is what stops one peer spoofing another.
- **Primitives and design choices.** Curve25519, ChaCha20-Poly1305, BLAKE2s and HKDF; why there is no cipher negotiation; and how a pre-shared key hedges against a future quantum attacker (Rosenpass automates that).
- **Linux networking.** Network namespaces and veth pairs; routing tables and policy routing (`ip rule`, fwmark); nftables hooks, chains, sets and conntrack-based NAT; why WireGuard's MTU is 1420 and what MSS clamping fixes; `rp_filter` and `ip_forward`; netlink, including WireGuard's generic-netlink family.
- **Roaming and NAT.** How the endpoint updates after an authenticated packet, and what `PersistentKeepalive` does for peers behind NAT.

**Read**

- [WireGuard whitepaper (Donenfeld, NDSS 2017)](https://www.wireguard.com/papers/wireguard.pdf) and the [protocol and cryptography page](https://www.wireguard.com/protocol/)
- [Noise Protocol Framework specification](https://noiseprotocol.org/noise.html), then [Noise Explorer](https://noiseexplorer.com/) to see the formal analysis of patterns
- [WireGuard formal verification page](https://www.wireguard.com/formal-verification/), with the mechanised cryptographic proof by Lipp, Blanchet and Bhargavan
- RFCs: [7748](https://www.rfc-editor.org/rfc/rfc7748) (Curve25519), [8439](https://www.rfc-editor.org/rfc/rfc8439) (ChaCha20-Poly1305), [7693](https://www.rfc-editor.org/rfc/rfc7693) (BLAKE2), [5869](https://www.rfc-editor.org/rfc/rfc5869) (HKDF)
- Man pages: `wg(8)`, `wg-quick(8)` (read the script itself), `ip-rule(8)`, `ip-netns(8)`, `network_namespaces(7)`, `veth(4)`, `nft(8)` and the [nftables wiki](https://wiki.nftables.org/)
- [Linux Advanced Routing and Traffic Control HOWTO](https://lartc.org/)
- Rami Rosen, *Linux Kernel Networking: Implementation and Theory*, for what happens inside the stack
- Avery Pennarun, "How Tailscale works" and "How NAT traversal works" on the Tailscale blog, for the practical side of tunnels through NAT
- Source: the `drivers/net/wireguard` directory in the Linux kernel, especially the handshake and timer code

**Exercises, before writing code**

1. Build a tunnel between two namespaces using only `ip`, `wg` and a veth pair. Then read `wg-quick`'s script and explain every line it adds beyond that.
2. Capture the handshake with `tcpdump` and identify the message types (initiation, response, cookie reply, transport data) from the first byte. Send garbage to the port and confirm nothing comes back.
3. Change one peer's `AllowedIPs` so it contains an address it should not own, and observe what the other peer does with a spoofed source.

**You can explain afterwards.** Why a stolen server private key does not reveal past sessions, why the initiator's identity is hidden from observers while the responder's static key must be known in advance (the I and K in IK), and how `wg-quick` routes all traffic through the tunnel without a routing loop.

## Phase 2: DNS leaks, kill switches and policy routing

**Understand**

- **Where leaks come from.** The system resolver choosing a DHCP-supplied server over the tunnel's, per-link DNS and routing domains in `systemd-resolved` (the `~.` catch-all domain), IPv6 paths that bypass an IPv4-only tunnel, browsers using their own DNS-over-HTTPS, and applications that cache or pre-resolve.
- **Kill-switch design.** A default-drop output policy with narrow exceptions for loopback, the tunnel interface, the endpoint's UDP port and DHCP. Think through the boot-time race, where traffic can flow before the rules load, and why the endpoint exception must be by address and port, not by interface.
- **Policy routing in practice.** How a fwmark on WireGuard's own socket lets `ip rule` send everything else into the tunnel without a loop, and how that interacts with your nftables rules.
- **What a recursive resolver reveals.** A recursive resolver contacts authoritative servers from its own address, so the VPN server's address is the identity DNS sees. Also learn EDNS Client Subnet and how it leaks client location.
- **DNS privacy features** that DNSentinel already implements: QNAME minimisation, DoT and DoH. Know what each protects and what it does not.

**Read**

- `wg-quick(8)` and its `Table` and `FwMark` handling; `systemd-resolved(8)` and `resolved.conf`; `nft(8)` output-hook examples on the nftables wiki
- [RFC 9156](https://www.rfc-editor.org/rfc/rfc9156) (QNAME minimisation), [RFC 7858](https://www.rfc-editor.org/rfc/rfc7858) (DoT), [RFC 8484](https://www.rfc-editor.org/rfc/rfc8484) (DoH)
- The firewall module of the open-source Mullvad VPN app, as a real-world kill switch to read
- Your own DNSentinel README sections on privacy and QNAME minimisation

**Exercises**

1. Write the nftables kill switch by hand. Bring the tunnel up, run `tcpdump` on the physical interface, then delete the `wg` link and confirm nothing escapes.
2. Repeat the test with IPv6 enabled and find the leak. Then close it.
3. Send a lookup with a random name and find it on DNSentinel's event socket with the peer's tunnel address.

**You can explain afterwards.** Every path by which a DNS query can leave a laptop, which of them your kill switch covers, and what you chose to do about IPv6.

## Phase 3: MITM theory, from the link layer to TLS

This is the core of the security half. Since you know the cryptography, the new material is how each protocol layer lets an attacker sit in the middle and what that leaves behind for a detector to see.

**Link layer and addressing**

- **ARP in depth.** Why ARP has no authentication, gratuitous ARP and its legitimate uses, address-conflict detection (RFC 5227), proxy ARP, and the Linux neighbour table states (`REACHABLE`, `STALE`, `DELAY`, `PROBE`) that your detector can read with `ip neigh`. Defences in real networks: Dynamic ARP Inspection with DHCP snooping, static entries, and 802.1X or MACsec. Then list the legitimate causes of a MAC change (lease change, failover, VRRP, NIC swap) because they are your false positives.
- **DHCP.** The DORA exchange, options 3, 6, 15, 54 and 119, relay agents, and how a rogue server wins by answering first. Know why DHCP snooping exists.
- **IPv6 and neighbour discovery.** Router advertisements and SLAAC, NDP spoofing, RA Guard (RFC 6105), SEND (RFC 3971) and why it is rarely deployed. Read how `mitm6` abuses DHCPv6 to take over DNS on networks that never configured IPv6.
- **Local name resolution.** LLMNR, mDNS and NBT-NS exist as fallbacks when DNS fails, and tools like Responder poison them. The canary-name detection technique works because any answer to a made-up name is proof of poisoning.
- **Wi-Fi (stretch).** Evil twin and KARMA attacks, why a shared WPA2 passphrase lets anyone who knows it decrypt others' traffic after capturing a handshake, WPA3's SAE, and 802.11w management-frame protection.

**Transport and application layers**

- **TLS 1.3 at the byte level.** The transcript hash, CertificateVerify, and exactly what a client can and cannot observe when a proxy terminates TLS with a locally trusted CA. Learn how corporate inspection and `mitmproxy` work, and which handshake fields change when a proxy is present.
- **Pinning and its history.** TOFU, application pinning, HPKP and why browsers removed it, and why a pin on the wrong key can lock users out.
- **Certificate Transparency.** Append-only Merkle logs, signed certificate timestamps, monitors and auditors. Learn to verify an inclusion proof yourself, and how an SCT embedded in a certificate changes what an attacker must do.
- **HSTS and SSL stripping.** Moxie Marlinspike's 2009 stripping attack, how HSTS and the preload list close it, and how tools such as Bettercap's HSTS hijack caplet work around non-preloaded sites.
- **TLS fingerprinting.** JA3, JA3S and JA4: how a server-hello fingerprint changes when a proxy re-terminates the connection, and how the NDSS 2017 HTTPS-interception study used client-hello fingerprints to spot proxies.
- **DNS attacks.** Spoofing and the Kaminsky attack (you already have `lab/attacks/kaminsky.py`), DNSSEC chain of trust, and why comparing resolver answers against DoH catches tampering. Learn to tell CDN variation from tampering using ASN or prefix comparison.

**Detection theory**

- **The base-rate fallacy.** A detector with a 1% false-positive rate is useless if attacks are rare. Axelsson's paper explains why, and it shapes how you report results.
- **Passive versus active detection.** What each can see, what each costs, and how active probes can themselves be abused.
- **Baselines and drift.** How trust is learned per network profile, and when a baseline should be re-learned.

**Read**

- RFCs: [826](https://www.rfc-editor.org/rfc/rfc826) (ARP), [5227](https://www.rfc-editor.org/rfc/rfc5227), [2131](https://www.rfc-editor.org/rfc/rfc2131) (DHCP), [8415](https://www.rfc-editor.org/rfc/rfc8415) (DHCPv6), [4861](https://www.rfc-editor.org/rfc/rfc4861) (NDP), [6105](https://www.rfc-editor.org/rfc/rfc6105) (RA Guard), [4795](https://www.rfc-editor.org/rfc/rfc4795) (LLMNR), [6762](https://www.rfc-editor.org/rfc/rfc6762) (mDNS)
- RFCs for TLS and the web PKI: [8446](https://www.rfc-editor.org/rfc/rfc8446) (TLS 1.3), [6797](https://www.rfc-editor.org/rfc/rfc6797) (HSTS), [6962](https://www.rfc-editor.org/rfc/rfc6962) (Certificate Transparency), [4033](https://www.rfc-editor.org/rfc/rfc4033) to [4035](https://www.rfc-editor.org/rfc/rfc4035) (DNSSEC)
- Durumeric et al., "The Security Impact of HTTPS Interception" (NDSS 2017)
- Axelsson, "The Base-Rate Fallacy and the Difficulty of Intrusion Detection" (ACM TISSEC, 2000)
- Marlinspike, "New Tricks for Defeating SSL in Practice" (Black Hat DC 2009)
- JA3 and JA3S from Salesforce Engineering, and the [JA4+ project](https://github.com/FoxIO-LLC/ja4)
- [hstspreload.org](https://hstspreload.org/) and [crt.sh](https://crt.sh/) for exploring real data
- Ivan Ristić, *Bulletproof TLS and PKI*; Chris Sanders, *Practical Packet Analysis*; and Stevens and Fall, *TCP/IP Illustrated, Volume 1*, for ARP, DHCP and ICMPv6 detail

**Exercises, before writing detectors**

1. In two namespaces, poison an ARP cache by hand with a few lines of Scapy. Inspect `ip neigh` on the victim before, during and after.
2. Watch a full DHCP exchange in Wireshark, then run a second `dnsmasq` as a rogue server and see which offer the client takes.
3. Fetch one certificate's embedded SCTs with the `cryptography` library and verify its inclusion proof against a log.
4. Run `mitmproxy` with its CA installed, and compare the certificate chain and the JA3S value with and without it.
5. Request an HSTS-preloaded site over plain HTTP from the lab and see what a stripping proxy changes.

**You can explain afterwards.** Which signal reveals each attack, which benign event can mimic it, and why combining two weak signals beats trusting one.

## Phase 3 tooling: packet capture and analysis

**Understand**

- **Scapy.** The layer model, `sniff(store=False, prn=...)`, `srp` for ARP who-has probes, `sendp` for crafted frames, and `rdpcap` for replaying captures in tests. Know its limits: it is slow per packet, so keep filters tight.
- **BPF.** How `pcap-filter(7)` expressions are compiled and run in the kernel, and the difference between classic BPF and eBPF. Write filters such as `arp or (udp and (port 67 or 68))` and check them on live traffic.
- **Raw sockets and capabilities.** `AF_PACKET` sockets, what `CAP_NET_RAW` and `CAP_NET_ADMIN` allow, and how to run the detector as an unprivileged user with only those two capabilities rather than as root.
- **Parsing certificates and DNS.** `cryptography.x509` for extensions including embedded SCTs, `ssl` and `socket` for fetching a peer certificate, and `dnspython` for DNS and DoH queries.
- **Network config from Python.** `pyroute2` for netlink, and `nft -j` (JSON) or the `nftables` Python binding for rules.
- **Reference tools.** Wireshark display filters such as `arp.duplicate-address-detected`, and Zeek or Suricata as comparison points for what a mature analyser reports on the same pcap.
- **Stretch: eBPF and XDP.** Only with a concrete reason, such as dropping forged ARP replies at the driver. If you try it, start with the `xdp-tutorial` repository.

**Read**

- [Scapy documentation](https://scapy.readthedocs.io/) and Seitz and Arnold, *Black Hat Python* (2nd edition), for the ARP-poisoning chapter
- `pcap-filter(7)`, `capabilities(7)`, `packet(7)`
- [pyroute2 documentation](https://docs.pyroute2.org/) and [dnspython documentation](https://dnspython.readthedocs.io/)
- The `cryptography` library's x509 reference
- [xdp-tutorial](https://github.com/xdp-project/xdp-tutorial), if you go the eBPF route

**Exercises**

1. Write a 30-line Scapy sniffer that logs every ARP reply with its source MAC and IP, and run it while you poison a namespace by hand.
2. Capture a benign DHCP renewal and a router reboot to pcap files. These become your false-positive test fixtures.
3. Replay a pcap through a detector function with `rdpcap` and assert on the events it emits. This is the pattern every Phase 3 test follows.

**You can explain afterwards.** Why a pcap-replay test is more trustworthy than a live test for a detector, and what a BPF filter saves you compared with filtering in Python.

## Phases 4 and 5: event-driven control and the dashboard

**Understand**

- **State machines for control.** Statecharts, explicit transitions, and why hysteresis and debouncing (a minimum quiet time before leaving an alert state) stop a system from flapping. Decide thresholds from your measured alert rates, not by feel.
- **Idempotent actions.** An action that is safe to run twice, such as "ensure the tunnel is up", survives retries and duplicate events. Learn the outbox pattern and an audit trail that links each action to the event that caused it.
- **Asyncio in practice.** Queues, task groups, cancellation, back-pressure, and reading a Unix socket without blocking. DNSentinel's event socket drops events for a reader that falls 4 MB behind, so your reader has to keep up.
- **Property-based testing.** Expressing "never oscillates faster than the quiet period" as a property and letting `hypothesis` search for counterexamples.
- **Streaming to a browser.** Server-Sent Events versus WebSockets, why SSE is enough for one-way alerts, and reconnect with `Last-Event-ID`.
- **Storage and metrics.** SQLite in WAL mode with retention, and the Prometheus data model and text exposition format that DNSentinel already serves.
- **Securing a security tool.** Local-only binding, token auth, and the fact that a dashboard listing your network's weaknesses is a target.

**Read**

- David Harel, "Statecharts: A Visual Formalism for Complex Systems" (1987)
- Martin Kleppmann, *Designing Data-Intensive Applications*, the chapter on stream processing
- Michael Nygard, *Release It!*, for stability patterns such as timeouts and circuit breakers
- Python `asyncio` documentation, and [hypothesis documentation](https://hypothesis.readthedocs.io/)
- [Prometheus documentation](https://prometheus.io/docs/) on data model and exposition format; [FastAPI documentation](https://fastapi.tiangolo.com/) and its streaming responses
- The HTML Living Standard section on server-sent events

**Exercises**

1. Draw the controller's state machine on paper with every transition and its guard, then write the table of event sequences it must handle, including the ugly ones (alternating attack and quiet).
2. Write a script that connects to DNSentinel's event socket, prints events, and sends `ping` and `list_rules`, so you understand the protocol before building on it.
3. Build a one-page SSE feed and kill and restart the server while watching how the browser reconnects.

**You can explain afterwards.** Why your thresholds are what they are, what happens when the controller restarts mid-incident, and how you know the dashboard never exposes anything it should not.

## Phase 6: attack tooling and evaluation method

**Understand**

- **The attacker's toolkit.** What each tool does on the wire so you can predict what your detector will see: Bettercap (`arp.spoof`, `dns.spoof`, `dhcp6.spoof`, HSTS hijack), Ettercap, Responder, `mitmproxy`, `dnsmasq` as a rogue DHCP server, `mitm6`, and Yersinia for DHCP attacks.
- **ATT&CK mapping.** Technique T1557, Adversary-in-the-Middle, and its sub-techniques for LLMNR and NBT-NS poisoning, ARP cache poisoning and DHCP spoofing. Tagging your scenarios with these makes the results legible to security teams. D3FEND lists the matching defensive techniques.
- **Evaluation done properly.** Detection rate with a confidence interval (bootstrap it), latency as median and 95th percentile, false alerts per hour on real benign traffic, and a baseline to beat. Learn why accuracy is the wrong headline metric here, and how the base-rate fallacy turns a small false-positive rate into thousands of alerts.
- **Reproducibility.** A scenario you cannot rerun from a clean checkout is an anecdote. Pin container image versions, seed anything random, and record the commands.
- **Lab safety and law.** Unauthorised interception and access are offences in most jurisdictions, including India under the IT Act. Keep the lab isolated, attack only machines you own, and say so in the README. This is general information, not legal advice.

**Read**

- [Bettercap documentation](https://www.bettercap.org/), [mitmproxy documentation](https://docs.mitmproxy.org/), and the Responder project page on GitHub
- [MITRE ATT&CK T1557](https://attack.mitre.org/techniques/T1557/) and [MITRE D3FEND](https://d3fend.mitre.org/)
- Sommer and Paxson, "Outside the Closed World: On Using Machine Learning for Network Intrusion Detection" (IEEE S&P 2010), for the pitfalls of evaluating detectors
- Axelsson (see Phase 3) again, now as a guide to reporting
- The National College of Ireland 2025 MSc thesis on a Cowrie honeypot with Bettercap ARP spoofing in a VirtualBox lab, as a published example of this kind of experiment: [norma.ncirl.ie/9548](https://norma.ncirl.ie/9548/)
- Your own `docs/results.md` in DNSentinel, which already reports baselines and confidence intervals. Reuse its structure.

**Exercises**

1. Run each attack by hand once and write down the three most visible artefacts it leaves, before you automate it.
2. Compute a bootstrap confidence interval for a detection rate from 30 runs in a short script, and keep the script.
3. Estimate your false alerts per day from one day of benign capture, then work out how many real attacks per year it would take for half your alerts to be real.

**You can explain afterwards.** Why 30 of 30 detections is not 100%, what the false-alert rate means for a real user, and what your baseline comparison does and does not prove.

## Phase 7: honeypots and deception

**Understand**

- **Interaction levels.** Low, medium and high interaction: what each emulates, what each captures, and the risk each carries. Cowrie is medium interaction, with a fake shell and filesystem.
- **How attackers spot honeypots.** Default banners, identical timing, fake filesystems that do not match a real system. A decoy that is trivially fingerprinted teaches an attacker to avoid it.
- **Deception beyond services.** Honeytokens and canary tokens, planted credentials, and ARP decoys on unused addresses. The value comes from the fact that no legitimate user touches them, which makes every hit high-signal.
- **The protocols you will imitate.** The SSH transport and authentication layers (RFC 4253 and RFC 4252) well enough to build a fake login with `asyncssh`, and HTTP behaviour that looks like a real admin panel.
- **Containment.** No outbound network, resource limits, read-only filesystems, and never exposing a decoy to the internet from a home network without strict isolation.
- **Intelligence output.** Tagging events with ATT&CK techniques, and optionally the STIX format for sharing indicators.

**Read**

- [Cowrie documentation](https://docs.cowrie.org/) and its source, to see how the fake filesystem and command handlers work
- [T-Pot](https://github.com/telekom-security/tpotce) and [OpenCanary](https://github.com/thinkst/opencanary) as reference designs, and [canarytokens.org](https://canarytokens.org/) for honeytokens
- [MITRE Engage](https://engage.mitre.org/) for a framework of deception activities
- [asyncssh documentation](https://asyncssh.readthedocs.io/)
- The 2025 National College of Ireland thesis from Phase 6, which combines a honeypot with MITM detection

**Exercises**

1. Run Cowrie in a container, attack it from another container, and read its JSON log.
2. Build a 50-line asyncio fake SSH server that records usernames and passwords, then try to fingerprint it the way an attacker would.
3. Put an ARP decoy on an unused address in your lab and scan the network from the attacker container.

**You can explain afterwards.** What your decoys cannot fool, why a decoy hit is stronger evidence than most detector signals, and how you kept it from becoming a pivot into your network.

## Study order, time and what to skip

Study each topic just before the phase that needs it, not all up front. The hours below are estimates for someone with your background and cover reading plus the by-hand exercises, not the coding.

| Phase | Study first | Hours | Do not move on until |
| --- | --- | --- | --- |
| 0 and 1 | Noise, WireGuard protocol, namespaces and veth, routing and nftables basics | 15 to 20 | You built a tunnel by hand and read `wg-quick` line by line |
| 2 | Leak paths, kill switch, policy routing, resolver behaviour | 8 to 10 | Your hand-written kill switch survives a pulled link, on IPv4 and IPv6 |
| 3 (theory) | ARP, DHCP, IPv6 ND, LLMNR, TLS interception, CT, HSTS, detection theory | 25 to 30 | You can name the signal and the false positive for each attack |
| 3 (tooling) | Scapy, BPF, capabilities, pcap replay | 8 to 10 | A replay test passes for one detector |
| 4 and 5 | State machines, asyncio, SSE, Prometheus | 10 to 12 | The controller's state diagram is drawn with every guard |
| 6 | Attack tools, ATT&CK, evaluation method | 10 | You ran every attack by hand and know its artefacts |
| 7 | Honeypot design, deception, containment | 8 to 10 | A decoy runs with no outbound path |

**A working loop for every topic**

1. Read the specification or paper's core section.
2. Reproduce the behaviour by hand with command-line tools.
3. Write the smallest code that does the same.
4. Write a test that would fail if you had misunderstood.
5. Write two sentences in your own words in `docs/notes/`, which later become README design notes.

**Skip, at least for now**

- Surveys of OpenVPN, IPsec and L2TP beyond an hour of comparison with WireGuard.
- Inventing any cryptography or a custom tunnel protocol.
- Machine learning for detecting MITM. Your signals are deterministic, and rules with good baselines will beat a model on this data.
- BGP and ISP-level interception, and kernel-module development.
- Learning every tool in Kali. Six attack tools are enough.
