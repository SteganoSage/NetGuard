# Phase 0: Skeleton (Weeks 1–2, Days 1–8)

**Phase goal.** A repo where every later phase has an obvious home, CI is green, and DNSentinel builds inside it.
**Phase done when.** `make test` is green, and `docker compose up dns` answers a query from the host.

Week 1 is study and exercises done by hand (Learning Path, Phases 0 and 1). Week 2 is the repo itself. The study comes first because the namespace tunnel you build by hand on Day 2 becomes the integration test fixture on Day 15.

---

## Day 0 (the weekend before Week 1): VPN fundamentals

**Goal.** Understand what a VPN tunnel is before studying WireGuard's details.

**Steps**
1. Read [VPN Fundamentals (From Zero)](../VPN%20Fundamentals%20(From%20Zero).md), sections 1 to 12 (about 3 to 4 hours).
2. Optional: build the toy tunnel in section 13, first plain, then encrypted (2 to 3 hours). It needs the veth pair from Day 2's script, so you can also do it after Day 2.
3. Read section 14 and write `docs/notes/00-vpn-basics.md` in your own words.

**Check.** The "ready for Day 1" list at the end of the guide: draw the packet-in-packet picture with real addresses, and explain the fwmark trick, server NAT, the five cryptographic properties and why DNS leaks.

---

## Week 1: WireGuard by hand

### Day 1: The protocol on paper

**Goal.** Be able to explain `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` letter by letter.

**Steps**
1. Read sections 1 to 5 of the WireGuard whitepaper: cryptokey routing, the handshake, cookies and timers.
2. Read the "Handshake patterns" section of the Noise spec. Draw the IK pattern (`<- s`, `-> e, es, s, ss`, `<- e, ee, se`), and next to each token write which DH it performs and what it adds.
3. Work out what `psk2` changes: where the PSK is mixed in, and why that hedges against a future quantum attacker.
4. Do the WSL environment check from the [plan README](README.md#development-environment-wsl2), and install the tools.

**Check.** `docs/notes/01-wireguard-handshake.md` answers three questions in your own words: why the initiator's identity is hidden, why a stolen static key does not reveal past sessions, and what MAC1 and MAC2 are for.

### Day 2: A tunnel between two namespaces with only `ip` and `wg`

**Goal.** Ping across a WireGuard tunnel you built yourself.

**Steps.** Put this in `scripts/lab/manual-tunnel.sh`. You will reuse it.

```bash
#!/usr/bin/env bash
set -euo pipefail
ip netns add ng-srv; ip netns add ng-cli
ip link add veth-s type veth peer name veth-c
ip link set veth-s netns ng-srv; ip link set veth-c netns ng-cli
ip -n ng-srv addr add 192.168.50.1/24 dev veth-s; ip -n ng-srv link set veth-s up
ip -n ng-cli addr add 192.168.50.2/24 dev veth-c; ip -n ng-cli link set veth-c up

umask 077
wg genkey | tee /tmp/srv.key | wg pubkey > /tmp/srv.pub
wg genkey | tee /tmp/cli.key | wg pubkey > /tmp/cli.pub

# Creating wg0 inside the namespace puts its UDP socket there too.
ip -n ng-srv link add wg0 type wireguard
ip netns exec ng-srv wg set wg0 private-key /tmp/srv.key listen-port 51820 \
    peer "$(cat /tmp/cli.pub)" allowed-ips 10.8.0.2/32
ip -n ng-srv addr add 10.8.0.1/24 dev wg0; ip -n ng-srv link set wg0 up

ip -n ng-cli link add wg0 type wireguard
ip netns exec ng-cli wg set wg0 private-key /tmp/cli.key \
    peer "$(cat /tmp/srv.pub)" allowed-ips 10.8.0.0/24 endpoint 192.168.50.1:51820
ip -n ng-cli addr add 10.8.0.2/24 dev wg0; ip -n ng-cli link set wg0 up

ip netns exec ng-cli ping -c 3 10.8.0.1
```

Write a matching `manual-tunnel-down.sh` that runs `ip netns del ng-srv ng-cli`.

**Check.** The ping succeeds, and `ip netns exec ng-srv wg show` lists a recent handshake.

### Day 3: Read the wire, then break the routing on purpose

**Goal.** Recognise each WireGuard message type from its bytes, and see cryptokey routing drop a spoofed source address.

**Steps**
1. `ip netns exec ng-srv tcpdump -ni veth-s -X udp port 51820`, then ping from the client. Find message types 1 (initiation, 148 bytes), 2 (response, 92 bytes) and 4 (transport data). Type 3 (cookie reply) only appears under load.
2. Send garbage to the port with `ip netns exec ng-cli bash -c 'echo hi > /dev/udp/192.168.50.1/51820'` and confirm that nothing comes back.
3. On the client, add a second address `10.8.0.99/32` to `wg0`, then ping the server with `-I 10.8.0.99`. The server drops it because the address is not in that peer's `AllowedIPs`. Now add it to `allowed-ips` on the server and watch the ping work.

**Check.** A note recording the byte sizes you saw, and one sentence on why `AllowedIPs` is an access list as well as a routing table.

### Day 4: Read `wg-quick` line by line

**Goal.** Know exactly what `wg-quick` does beyond your Day 2 script, because your peer manager and kill switch will do the same things.

**Steps**
1. Open `$(which wg-quick)`, which is a bash script. Follow `add_default`: the fwmark, `ip rule add not fwmark ... table ...`, `suppress_prefixlength 0`, and the nft rules it adds to stop spoofed packets.
2. Write `docs/notes/04-wg-quick.md` as a list of every command it runs for `AllowedIPs = 0.0.0.0/0`, with one line per command saying why it is there.
3. Skim the nftables wiki pages "Simple ruleset for a workstation" and "Configuring chains". You will need them in Phase 2.

**Check.** You can explain how `wg-quick` routes all traffic into the tunnel without the tunnel's own UDP packets looping back into it.

---

## Week 2: The repo

### Day 5: Repo scaffold and tooling

**Goal.** An empty but correctly wired Python project, with a first commit.

**Steps**
1. Inside WSL, run `git init` if needed, and add a `.gitignore` covering Python, `node_modules`, `build/`, `.venv`, `*.pcap` outside `tests/fixtures`, and `*:Zone.Identifier`.
2. `uv init --package --name netguard`, then move the code to the `src/netguard/` layout.
3. Create the directories for later phases with an `__init__.py` each: `events`, `vpn`, `detector`, `controller`, `agent`, `honeypot`, `dashboard_api`. Next to them create `tests/{unit,replay,integration}`, `deploy/`, `lab/`, `scripts/` and `docs/notes/`.
4. Add the dev dependencies: `uv add --dev pytest pytest-asyncio hypothesis ruff mypy`. Add a `Makefile`:

```make
.PHONY: check lint typecheck test test-integration
check: lint typecheck test
lint:      ; uv run ruff check . && uv run ruff format --check .
typecheck: ; uv run mypy src
test:      ; uv run pytest tests/unit tests/replay -q
test-integration: ; sudo -E env PATH=$$PATH uv run pytest tests/integration -q
```

5. In `pyproject.toml`, configure ruff (`select = ["E","F","I","B","UP","S","ASYNC"]`), mypy (`strict = true`) and `[project.scripts] netguard = "netguard.cli:app"`.
6. Create `docs/planning/daily-plan/PROGRESS.md` and tick off Days 1 to 5.

**Check.** `make check` passes on the empty project (one placeholder test), and the first commit is made.

### Day 6: The event schema and the event bus

**Goal.** `netguard.events` is finished, tested and final. Every later phase depends on it.

**Code sketch** (`src/netguard/events/schema.py`):

```python
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4
from pydantic import BaseModel, ConfigDict, Field


class Source(StrEnum):
    VPN = "vpn"
    DETECTOR = "detector"
    DNS = "dns"
    HONEYPOT = "honeypot"
    CONTROLLER = "controller"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class Event(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    v: Literal[1] = 1
    id: str = Field(default_factory=lambda: uuid4().hex)
    ts: datetime = Field(default_factory=lambda: datetime.now(UTC))
    source: Source
    kind: str = Field(pattern=r"^[a-z][a-z0-9_]*$")  # arp_spoof, peer_added, ...
    severity: Severity = Severity.INFO
    subject: str | None = None  # peer name, IP or MAC
    detail: dict[str, Any] = Field(default_factory=dict)
```

**The bus** (`src/netguard/events/bus.py`). `publish()` is a plain function that any process can call. `BusServer` is the one long-running process that does the fan-out.

```python
def publish(event: Event, log_path: Path = DEFAULT_LOG) -> None:
    line = (event.model_dump_json() + "\n").encode()
    fd = os.open(log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    try:
        os.write(fd, line)  # one write() per line, so lines never interleave
    finally:
        os.close(fd)


class BusServer:
    """Tails the JSONL log and sends each new line to every socket subscriber."""

    async def serve(self) -> None: ...  # asyncio.start_unix_server(...)
    async def _tail(self) -> AsyncIterator[bytes]: ...

    # A subscriber whose write buffer passes 4 MB is disconnected, not waited for.
```

**Tests.** Round-trip JSON through the model. Reject unknown fields and bad `kind` values. Have 4 processes publish 1,000 events each at the same time and check that every line parses. Connect two subscribers and check that both receive a published event.

**Check.** `make check` is green, with at least 8 tests in `tests/unit/test_events.py`.

### Day 7: Vendor DNSentinel

**Goal.** DNSentinel's full main line is in `dns/` as a git subtree, on a `netguard` branch you own.

**Steps.** In the DNSentinel repo:

```bash
git switch dns-tunneling                 # the main line, the branch with 8ec622e
git merge --no-ff dashboard-development  # the single extra commit
git merge --no-ff pranav
ctest --test-dir build --output-on-failure   # still 438 passing and 1 skipped?
git switch -c netguard && git push -u origin netguard
```

In NetGuard (subtree needs at least one commit to exist):

```bash
git remote add dnsentinel <DNSentinel URL>
git subtree add --prefix=dns dnsentinel netguard --squash
```

Then create `dns/PATCHES.md`, which NetGuard owns. It holds a table with the columns *patch, reason, upstream commit, date*, empty for now. Write down the rule as well: **never edit `dns/` directly.** Change the `netguard` branch upstream, then run `git subtree pull --prefix=dns dnsentinel netguard --squash`.

**Check.** `cmake -S dns -B build/dns -G Ninja && cmake --build build/dns && ctest --test-dir build/dns` passes inside NetGuard.

### Day 8: CI, compose and the phase check (buffer day)

**Goal.** Both Phase 0 "done when" conditions are true.

**Steps**
1. Add `.github/workflows/ci.yml` with two jobs:

```yaml
jobs:
  python:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
      - run: uv sync --all-extras --dev
      - run: make check
  dns:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - run: sudo apt-get update && sudo apt-get install -y cmake ninja-build  # plus DNSentinel's deps from its README
      - run: cmake -S dns -B build/dns -G Ninja -DCMAKE_BUILD_TYPE=Release
      - run: cmake --build build/dns
      - run: ctest --test-dir build/dns --output-on-failure
```

2. Add `compose.yaml` with a `dns` service that builds from `dns/lab/images/dnsentinel`. Mount a `deploy/dns/dnsentinel.dev.yaml` that listens on `0.0.0.0:53` inside the container, and publish it as `127.0.0.1:5300:53/udp` (port 53 on WSL is often taken by `systemd-resolved`, and 5353 is mDNS).
3. Use the rest of the day as buffer for anything left over from Days 5 to 7.

**Check.** CI is green on GitHub, and `docker compose up -d dns && dig @127.0.0.1 -p 5300 example.com +short` returns an address. **Phase 0 is done.**
