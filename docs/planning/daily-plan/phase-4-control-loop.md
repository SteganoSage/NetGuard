# Phase 4: Control loop (Weeks 14–15, Days 53–60)

**Phase goal.** When the detector sees an attack, the VPN engages and DNSentinel tightens by itself, and the system settles back when the attack ends.
**Phase done when.** In the lab, an ARP-spoofing run triggers the VPN within a time you measure and report, and the attacker's capture afterwards shows only WireGuard ciphertext.

Week 14 covers the DNSentinel side: the two upstream patches, plus a client library that uses them through the server agent. Week 15 is the controller itself.

---

## Week 14: Study, and the DNSentinel patches

### Day 53: State machine on paper, and the DNSentinel protocol by hand

**Study (about 1 hour).** Harel's statecharts paper (the first half), the Learning Path's notes on hysteresis and idempotent actions, and `asyncio` queues and cancellation.

**Exercise 1.** Draw the state machine on paper (photograph it into `docs/notes/53-controller.png`):

| From | Event or timer | Guard | To | Actions on entry |
| --- | --- | --- | --- | --- |
| NORMAL | medium | none | SUSPECT | notify (low) |
| NORMAL or SUSPECT | high or critical | none | UNDER_ATTACK | tunnel up, kill switch, DNS enforce, notify |
| SUSPECT | medium | another medium in the last 60 s | UNDER_ATTACK | as above |
| SUSPECT | tick | quiet for 300 s or more | NORMAL | none |
| UNDER_ATTACK | tick | no medium or higher for 300 s or more | RECOVERING | notify |
| RECOVERING | medium or higher | none | UNDER_ATTACK | (actions are idempotent, so nothing new) |
| RECOVERING | tick | quiet for 60 s more | NORMAL | DNS monitor; tunnel down only if `auto_disengage` |

Then write a table of the event sequences it must handle, including the ugly ones: an attack and quiet alternating every 4 minutes, a high event exactly at 300 s, and a restart in the middle of an incident.

**Exercise 2.** Using `scripts/dev/watch_dns_events.py` as a starting point, send `ping` and `list_rules` to DNSentinel by hand. Copy the exact request and response format into `tests/fixtures/dnsentinel/commands.md`.

**Check.** The table and the fixtures file exist.

### Day 54: DNSentinel patch 1, the `--envelope` flag (Python)

Work in the **DNSentinel repo, on the `netguard` branch**, never in `dns/`.

- In `analyzer.live`, add `--envelope`. When it is set, each alert JSON line is wrapped so that it parses directly as a NetGuard `Event`:

```python
SEVERITY = {
    "tunnel": "high",
    "dga": "medium",
    "forged_reply": "high",
}  # check against the real alert types


def envelope(alert: dict[str, Any]) -> dict[str, Any]:
    return {
        "v": 1,
        "id": uuid.uuid4().hex,
        "ts": datetime.now(UTC).isoformat(),
        "source": "dns",
        "kind": f"dns_{alert.get('type', 'alert')}",
        "severity": SEVERITY.get(alert.get("type", ""), "medium"),
        "subject": alert.get("client"),
        "detail": alert,
    }
```

- Add a test in DNSentinel's Python suite: one alert in, the envelope fields out, and the original kept unchanged in `detail`.
- Copy one enveloped line into NetGuard's `tests/fixtures/dnsentinel/enveloped_alert.json`, with a NetGuard test that it parses as an `Event`.

**Check.** DNSentinel's Python tests pass, and the patch is committed upstream on `netguard`.

### Day 55: DNSentinel patch 2, the `set_mode` command (C++, the only C++ change)

- Follow exactly how `add_rule` is parsed and answered in `core/server/rule_commands.cpp`.
- The DGA stage must read the mode **per query** from shared state, not from the startup config. The usual shape:

```cpp
// wherever the DGA stage keeps its config
std::atomic<DgaMode> dga_mode_{config.ml.dga.mode};

// in the per-query path
if (dga_mode_.load(std::memory_order_relaxed) == DgaMode::Enforce && score >= threshold) { /* block */ }

// in rule_commands.cpp
// {"cmd":"set_mode","dga":"enforce"} -> validate "monitor"|"enforce", store, reply {"ok":true,"dga":"enforce"}
```

- Add ctest cases for a valid switch, an invalid value (it must reply with an error and leave the mode unchanged), and a check that queries after the switch use the new mode.
- Optional, if the socket mode is a problem: a config option `events.socket_group` that makes the socket 0660 for that group. Record it as a separate patch.

**Check.** The full ctest suite passes (438 or more tests), and the patch is committed upstream.

### Day 56: Pull the patches in, and the DNS client

- `git subtree pull --prefix=dns dnsentinel netguard --squash`, then add both patches to `dns/PATCHES.md` with their reason and commit hash.
- `src/netguard/dns/client.py`, a small async client for the command socket:

```python
async def dns_command(sock: Path, payload: dict[str, Any], timeout: float = 2) -> dict[str, Any]:
    async with asyncio.timeout(timeout):
        reader, writer = await asyncio.open_unix_connection(sock)
        try:
            writer.write(json.dumps(payload).encode() + b"\n")
            await writer.drain()
            return json.loads(await reader.readline())
        finally:
            writer.close()
            await writer.wait_closed()
```

- **Server agent v1.** Add `POST /dns/mode` and `POST /dns/rules` (with a TTL) that call `dns_command` on the server, plus `GET /dns/seen?name=` for the Phase 2 leak test (remove that `TODO(phase3)`).

**Check.** From the laptop, through the agent, `set_mode enforce` followed by a DGA-looking name gets the name blocked, and `set_mode monitor` lets it through again.

---

## Week 15: The controller

### Day 57: The pure state machine

**Goal.** A state machine with no I/O and an injected clock, which returns a list of action objects.

```python
class State(StrEnum):
    NORMAL = "normal"
    SUSPECT = "suspect"
    UNDER_ATTACK = "under_attack"
    RECOVERING = "recovering"


@dataclass
class Controller:
    quiet: float = 300.0
    settle: float = 60.0
    window: float = 60.0
    state: State = State.NORMAL
    entered_at: float = 0.0
    last_alert_at: float = float("-inf")
    mediums: deque[float] = field(default_factory=deque)

    def on_event(self, sev: Severity, now: float) -> list[Action]:
        if sev.rank < Severity.MEDIUM.rank:
            return []
        self.last_alert_at = now
        self.mediums.append(now)
        while self.mediums and now - self.mediums[0] > self.window:
            self.mediums.popleft()
        if sev.rank >= Severity.HIGH.rank or len(self.mediums) >= 2:
            return self._go(State.UNDER_ATTACK, now)
        if self.state is State.NORMAL:
            return self._go(State.SUSPECT, now)
        if self.state is State.RECOVERING:
            return self._go(State.UNDER_ATTACK, now)
        return []

    def on_tick(self, now: float) -> list[Action]:
        quiet_for = now - self.last_alert_at
        match self.state:
            case State.SUSPECT if quiet_for >= self.quiet:
                return self._go(State.NORMAL, now)
            case State.UNDER_ATTACK if quiet_for >= self.quiet:
                return self._go(State.RECOVERING, now)
            case State.RECOVERING if now - self.entered_at >= self.settle:
                return self._go(State.NORMAL, now)
        return []
```

`_go` returns the entry actions for the new state, or `[]` if the state did not change. There is one controller per network profile.

**Check.** Unit tests cover every row of the Day 53 table.

### Day 58: Property tests

```python
sev = st.sampled_from([Severity.LOW, Severity.MEDIUM, Severity.HIGH])
streams = st.lists(st.tuples(st.floats(0, 3600, allow_nan=False), sev), max_size=60)


@given(streams)
def test_always_returns_to_normal(evs):
    c, evs = Controller(), sorted(evs, key=lambda e: e[0])
    for t, s in evs:
        c.on_tick(t)
        c.on_event(s, t)
    end = (evs[-1][0] if evs else 0) + c.quiet + c.settle + 2
    for t in range(int(evs[-1][0] if evs else 0), int(end) + 1):
        c.on_tick(float(t))
    assert c.state is State.NORMAL


@given(streams)
def test_never_reaches_normal_within_quiet_of_an_alert(evs):
    ...
    # record every transition into NORMAL and assert now - last_alert_at >= quiet
```

Turn the Day 53 "ugly sequences" into explicit `@example`s.

**Check.** Both properties pass with `max_examples=1000`, and you have checked that breaking the hysteresis on purpose makes them fail.

### Day 59: Actions, dry run, override and audit

- **Actions** are idempotent ("ensure" semantics):
  - `EnsureTunnelUp`: `wg show wg0` exists, otherwise `netguard-client up`.
  - `EnsureKillSwitch`: the table exists, otherwise apply it.
  - `SetDnsMode(mode)`: calls the agent.
  - `BlockForPeer(domain, ttl)`: only when the incident contains a `dns_tunnel` alert.
  - `Notify`: `notify-send` and, optionally, a webhook URL.
  - `RecordIncident`.
- **The executor** runs each action with a timeout and 3 retries with backoff, and never blocks the event loop (`asyncio.to_thread` for subprocess calls).
- **Dry run** (`--dry-run`): the executor logs and audits but does nothing. It is the **default** until Day 60 passes.
- **Manual override**: `netguard control hold normal|under_attack --for 30m`. While a hold is active, the controller ignores transitions.
- **Audit log**: every action publishes `action_taken` (source `controller`) with `detail={"action": ..., "caused_by": <event id>, "result": ...}`. Every transition publishes `state_changed`.
- **Restarts.** The controller saves its state (state, `entered_at`, `last_alert_at`) to SQLite on every transition, and loads it at startup, so a restart in the middle of an incident does not drop the protection.

**Check.** Integration tests with a fake executor show the right audit trail for an ARP incident, and a restart in the middle of an incident resumes in UNDER_ATTACK.

### Day 60: Lab measurement and the phase check (buffer day)

This uses the `three-ns.sh` lab (the full Docker lab arrives in Phase 6):
1. `victim` runs the detector and controller (not in dry-run mode), with a WireGuard client config pointing at a server namespace.
2. Start ARP spoofing from `attacker`, with `tcpdump -w attacker.pcap` running in `attacker`.
3. Measure **t_detect** (first forged packet to the incident) and **t_protect** (incident to the kill switch and tunnel being up). Run it 10 times and record the median and the maximum in `live-catches.md`.
4. Open `attacker.pcap`: after t_protect, only UDP 51820 (WireGuard) from `victim` should be visible.

**Check.** The numbers are recorded and the ciphertext-only capture is in `docs/evidence/phase4-arp.pcap`. **Phase 4 is done.** Fill in the resume line with t_detect and t_protect.
