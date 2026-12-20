# Phase 6: Attack lab, evaluation and demo (Weeks 18–20, Days 69–80)

**Phase goal.** Repeatable attacks, measured results against a baseline, and a five-minute demo. This phase is what an interviewer remembers.
**Phase done when.** The README has the results table, an architecture diagram and a demo recording.

**Safety, before anything else.** The lab networks are `internal: true`: no route to the internet and none to your LAN. Attacks run only against containers you own. The README says this.

---

## Week 18: Building the lab

### Day 69: Study the attack tools, and the lab topology

**Study.** What each tool does on the wire: Bettercap (`arp.spoof`, `dns.spoof`, `hstshijack`), Responder, `mitmproxy` and `dnsmasq`. Also MITRE ATT&CK T1557 and its sub-techniques (.001 LLMNR/NBT-NS poisoning, .002 ARP cache poisoning, .003 DHCP spoofing), and the matching D3FEND entries.

**Build** `lab/compose.yaml`:

```yaml
networks:
  lan: { driver: bridge, internal: true, ipam: { config: [{ subnet: 172.30.0.0/24 }] } }
  wan: { driver: bridge, internal: true, ipam: { config: [{ subnet: 172.31.0.0/24 }] } }

services:
  gateway:    # dnsmasq for DHCP and DNS on lan, routes lan to wan
    build: lab/images/gateway
    networks: { lan: { ipv4_address: 172.30.0.1 }, wan: { ipv4_address: 172.31.0.1 } }
    cap_add: [NET_ADMIN]
  victim:     # netguard detector, controller and wg client
    build: { context: ., dockerfile: lab/images/victim/Dockerfile }
    networks: { lan: { ipv4_address: 172.30.0.10 } }
    cap_add: [NET_ADMIN, NET_RAW]
  attacker:   # bettercap, responder, mitmproxy, dnsmasq; image versions pinned
    build: lab/images/attacker
    networks: { lan: { ipv4_address: 172.30.0.66 } }
    cap_add: [NET_ADMIN, NET_RAW]
  vpn:        # netguard server, DNSentinel and the agent: the "EC2" of the lab
    build: { context: ., dockerfile: lab/images/vpn/Dockerfile }
    networks: { wan: { ipv4_address: 172.31.0.2 } }
    cap_add: [NET_ADMIN]
  web:        # the fake "internet": an HTTPS site with HSTS, a public CA chain from a lab CA, and an authoritative DNS zone
    build: lab/images/web
    networks: { wan: { ipv4_address: 172.31.0.80 } }
```

The lab CA plays the part of a "public CA" for the `web` service. The detector's TLS checks compare the view from `victim` with the view from `vpn`, exactly as they compare the laptop with EC2. Write down how the lab maps onto the real setup.

**Check.** `make lab-up` starts everything, `victim` reaches `web` through `gateway`, and none of the containers can reach `1.1.1.1`.

### Day 70: Run each attack by hand

For each of the six attacks, start it by hand from `attacker`, watch `victim`, and write the three most visible artefacts into `lab/scenarios/NOTES.md`:
ARP spoofing (`bettercap -eval "set arp.spoof.targets 172.30.0.10; arp.spoof on"`), DNS spoofing (`dns.spoof`), rogue DHCP (a second `dnsmasq`), SSL stripping (`hstshijack`), TLS interception (`mitmproxy` with its CA installed in `victim`) and LLMNR poisoning (`responder -I eth0`).

**Check.** Every attack works by hand, and every one is caught by the matching detector. If one is not, fix that first.

### Day 71: Scenario files and the runner

**A scenario** (`lab/scenarios/arp_spoof_gateway.yaml`):

```yaml
name: arp_spoof_gateway
technique: T1557.002
attacker:
  cmd: ["bettercap", "-iface", "eth0", "-eval", "set arp.spoof.targets 172.30.0.10; arp.spoof on"]
duration_s: 60
expect:
  kind: arp_mac_changed        # the first matching event counts as detection
  within_s: 30
benign: false
```

**The runner** (`lab/runner.py`, run as `make lab-run SCENARIO=... N=30`): for each run it resets the lab state (flushes ARP and neighbour caches, restarts the victim's detector with a fresh baseline from a snapshot), subscribes to the victim's event bus, records `t0` and starts the attacker command, waits for the expected event or the timeout, stops the attack, and waits for the controller to reach NORMAL before the next run.

**Check.** One scenario runs 3 times in a row with no manual steps in between.

### Day 72: Metrics output

- Each run writes `lab/results/<scenario>/<run>.json` with `detected`, `latency_s`, `t_protect_s`, the ids of the events seen and any unexpected alerts.
- `scripts/eval/summarise.py` combines the runs into `lab/results/summary.json` and prints a markdown table.
- Pin every image by digest, record the git commit in each result file, and seed anything random.

**Check.** The summary table renders for one scenario with 3 runs.

---

## Week 19: Measuring

### Day 73: Thirty runs, part 1

Run 30 times each: ARP spoofing, DNS spoofing and rogue DHCP. While they run, write the statistics script:

```python
def wilson_interval(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% interval for a detection rate. Unlike a bootstrap, it still works for 30 out of 30."""
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, centre - half), min(1.0, centre + half)


def latency_ci(xs: list[float], iters: int = 10_000, seed: int = 0) -> tuple[float, float]:
    rng = np.random.default_rng(seed)
    meds = np.median(rng.choice(xs, (iters, len(xs))), axis=1)
    return tuple(np.percentile(meds, [2.5, 97.5]))
```

30 out of 30 gives a Wilson lower bound of about 0.89. That is the honest number to quote, and it answers the Learning Path question "why 30 of 30 is not 100%".

**Check.** Three scenarios done, with CIs computed.

### Day 74: Thirty runs, part 2

Run 30 times each: SSL stripping, TLS interception and LLMNR poisoning. Investigate every miss and every unexpected alert, and write each one up instead of hiding it.

**Check.** All six scenarios have 30 runs each in `summary.json`.

### Day 75: The arpwatch baseline

- Run `arpwatch` in `victim` during the ARP scenarios (and the benign set from Day 77), and parse its log for detections and time to first report.
- Note what arpwatch is designed for (station changes, reported by email or syslog) so the comparison is fair: it has no active probe and no DHCP correlation.

**Check.** A comparison row for NetGuard against arpwatch on ARP spoofing: detection rate, median latency and false alerts on the benign set.

### Day 76: Ablation, with and without active probes

- Rerun ARP spoofing and rogue DHCP with `active_probes = false` (passive only), 30 runs each.
- Expect rogue DHCP to be missed until the victim renews, and ARP to be slower. Measure it rather than assuming.

**Check.** The ablation rows are in the summary.

---

## Week 20: Benign evaluation, write-up, demo

### Day 77: The benign scenario set, and the long false-positive run

- Benign scenarios, 10 runs each: a DHCP renewal, a router reboot (restart `gateway`), the VPN going on and off, and a gateway "failover" (a new MAC announced by gratuitous ARP **and** a matching DHCP ACK).
- Start a 24 to 48 hour run on your real home network with the final build.

**Check.** The benign scenarios produce 0 incidents of medium or higher (or each one is explained), and the long run has started.

### Day 78: Results table and architecture diagram

- The README results table:

| Attack | Technique | Detected (95% CI) | Median / p95 latency | t_protect | arpwatch |
| --- | --- | --- | --- | --- | --- |
| ARP spoofing | T1557.002 | 30/30 (0.89–1.00) | x s / y s | z s | … |
| … | | | | | |

  followed by false alerts per day from the long run, and the ablation rows.
- Draw the architecture diagram (excalidraw or draw.io, exported to `docs/img/architecture.svg`). It shows the laptop or Pi (detector, controller, dashboard), EC2 (WireGuard, DNSentinel, agent), the event flow, and where each trust boundary is.

**Check.** The table is in the README with real numbers, and the diagram renders on GitHub.

### Day 79: Demo script and recording

Write and rehearse the five-minute script in `docs/demo.md`:
1. (0:00) The dashboard shows NORMAL, and the victim browses normally.
2. (0:45) The attacker starts ARP spoofing. Show Wireshark on the attacker side with cleartext visible.
3. (1:30) The alert appears, the state changes to UNDER_ATTACK, and the tunnel and kill switch come up. Show the incident timeline.
4. (2:30) The attacker's Wireshark now shows only UDP 51820.
5. (3:15) From the victim, trigger a tunnelling-style domain, and DNSentinel blocks it for that peer. Show the DNS page.
6. (4:15) The attack stops, the state goes to RECOVERING and then NORMAL, and you show the audit log.

Record it with OBS at 1080p, keeping it under 5 minutes, and upload it as an unlisted video. Embed a GIF of steps 2 to 4 in the README.

**Check.** The recording is linked from the README.

### Day 80: Packaging, and the phase check (buffer day)

- README order: the pitch, the diagram, the demo, the results, the quick start, then the design notes (taken from `docs/notes/`).
- Put the long-run false-alert number in the table.
- Pin both repos on GitHub, and write the resume bullets with the measured numbers into `docs/notes/resume.md`.
- Practise the two-minute pitch out loud: the problem, the three layers, one measured result, and one design decision you would defend.

**Check.** A friend who has never seen the project can follow the README from clone to `make lab-up` to a detected attack. **Phase 6 is done, and so is the core project.**
