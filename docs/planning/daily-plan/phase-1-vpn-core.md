# Phase 1: VPN core (Weeks 3–4, Days 9–16)

**Phase goal.** A phone scans a QR code, joins your VPN and browses through it. Revoking the peer cuts it off within seconds.
**Phase done when.** A real phone connects by QR, `peer revoke` ends its session, and the namespace test passes in CI or locally.

**Design rules for this phase**
- The SQLite database is the source of truth. The live `wg0` and the rendered `wg0.conf` are both derived from it.
- Every call to `wg` or `ip` goes through a single function, as an argument list (never `shell=True`), and that function can be swapped for a fake in tests.
- Client private keys are never stored (see [plan README](README.md#changes-to-the-phase-plan)).

---

## Week 3: Keys, peers, configs

### Day 9: `vpn/keys.py`

**Goal.** Produce keys in exactly the format `wg` uses.

**Code sketch**

```python
import base64, os
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def _clamp(raw: bytes) -> bytes:  # RFC 7748 clamping, as `wg genkey` does
    b = bytearray(raw)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return bytes(b)


def generate_private_key() -> str:
    return base64.b64encode(_clamp(os.urandom(32))).decode()


def public_key(private_b64: str) -> str:
    raw = base64.b64decode(private_b64, validate=True)
    if len(raw) != 32:
        raise ValueError("WireGuard keys are 32 bytes")
    pub = X25519PrivateKey.from_private_bytes(raw).public_key()
    return base64.b64encode(pub.public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def generate_preshared_key() -> str:
    return base64.b64encode(os.urandom(32)).decode()
```

**Tests**
- The key is 44 base64 characters, decodes to 32 bytes, and the clamping bits are set.
- **Interop:** pipe your private key into `wg pubkey` and compare with `public_key()`. Also go the other way: take `wg genkey` output and check that your function gives the same public key as `wg pubkey`. Skip the test if `shutil.which("wg")` is `None`.

**Check.** The interop test passes 100 times in a loop (`pytest --count` or a `for` loop in the test).

### Day 10: `vpn/peers.py`, the store and the IP allocator

**Goal.** Add, list and revoke peers in SQLite, and hand out addresses from `10.8.0.0/24`.

**Schema**

```sql
CREATE TABLE IF NOT EXISTS peers (
  id          INTEGER PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  public_key  TEXT NOT NULL UNIQUE,
  tunnel_ip   TEXT NOT NULL UNIQUE,      -- never reused, even after revoke
  created_at  TEXT NOT NULL,
  revoked_at  TEXT
);
```

**Allocator**

```python
from ipaddress import IPv4Address, IPv4Network


def allocate(net: IPv4Network, taken: set[IPv4Address]) -> IPv4Address:
    server = net.network_address + 1  # 10.8.0.1 is the server
    for ip in net.hosts():
        if ip != server and ip not in taken:
            return ip
    raise PoolExhausted(net)
```

Addresses are **never reused**, because old DNS events and alerts name peers by tunnel IP, and a reused address would blame the wrong device. A /24 gives 253 addresses over the lifetime of the store, which is plenty for personal use. Write that decision in a note.

**Tests.** Allocation skips the server address and taken addresses, an exhausted pool raises, revoked peers keep their address, and duplicate names are rejected. Add a `hypothesis` test: any sequence of add and revoke calls never hands out the same address twice.

**Check.** All tests pass with `PeerStore(":memory:")`.

### Day 11: Config rendering and QR codes

**Goal.** Render the server `wg0.conf` and client configs from Jinja templates, checked against golden files.

**Client template** (`src/netguard/vpn/templates/client.conf.j2`):

```ini
[Interface]
PrivateKey = {{ client_private_key }}
Address = {{ peer.tunnel_ip }}/32
DNS = {{ dns }}
MTU = 1420

[Peer]
PublicKey = {{ server.public_key }}
{% if psk %}PresharedKey = {{ psk }}
{% endif %}Endpoint = {{ server.endpoint }}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

- Until Phase 2, `dns` is a public resolver (for example `1.1.1.1`). In Phase 2 it becomes `10.8.0.1`.
- `::/0` is in `AllowedIPs` from the start, so IPv6 goes into the tunnel instead of leaking (more on this in Phase 2).
- The server template loops over non-revoked peers and writes one `[Peer]` block for each.
- QR code: `qrcode.make(config_text)` for a PNG, and `qrcode.QRCode().print_ascii()` for the terminal.

**Tests.** Golden files live in `tests/unit/golden/`. Add a `--update-golden` pytest option for when you change a template on purpose. Also check that the rendered client config parses back with `configparser`.

**Check.** Golden tests pass, and the PNG QR code decodes back to the exact config text (check with `zbarimg` or the `pyzbar` package).

### Day 12: `vpn/wg.py`, a thin wrapper with live changes

**Goal.** Add and remove peers on a running interface without dropping anyone else's session.

**Code sketch**

```python
Runner = Callable[..., subprocess.CompletedProcess[str]]


class WireGuard:
    def __init__(self, iface: str = "wg0", run: Runner = subprocess.run) -> None:
        self.iface, self._run_fn = iface, run

    def _run(self, *args: str, stdin: str | None = None) -> str:
        res = self._run_fn(
            ["wg", *args], input=stdin, capture_output=True, text=True, timeout=10, check=False
        )
        if res.returncode != 0:
            raise WgError(args, res.stderr.strip())
        return res.stdout

    def add_peer(self, pub: str, ip: str, psk: str | None = None) -> None:
        args = ["set", self.iface, "peer", pub, "allowed-ips", f"{ip}/32"]
        if psk:  # wg reads the PSK from a file
            args += ["preshared-key", "/dev/stdin"]
        self._run(*args, stdin=psk)

    def remove_peer(self, pub: str) -> None:
        self._run("set", self.iface, "peer", pub, "remove")

    def latest_handshakes(self) -> dict[str, int]:
        out = self._run("show", self.iface, "latest-handshakes")
        return {k: int(v) for k, v in (l.split("\t") for l in out.splitlines() if l)}
```

Also write `sync(store)`, which compares `wg show wg0 peers` with the store, then adds missing peers and removes revoked ones. It runs at startup and after every change, and it fixes any drift between the two.

**Tests.** A `FakeRunner` records the argument lists, and you assert on them, including that the PSK goes through stdin and never appears in the argument list (an argument list is visible in `ps`).

**Check.** Unit tests are green, and a manual run against the Day 2 namespaces (`ip netns exec ng-srv ...`) adds a peer live.

---

## Week 4: CLI, events, integration test, real deployment

### Day 13: `netguard peer add | list | revoke | qr`

**Goal.** A usable CLI built with `typer` that publishes events.

**Steps**
- `peer add NAME [--psk]` generates the client keys, allocates an address, stores the public key, calls `wg.add_peer`, re-renders `wg0.conf`, prints the config and QR code once, and publishes `peer_added`.
- `peer list` prints a table: name, IP, created, revoked, last handshake.
- `peer revoke NAME` marks the peer revoked, calls `wg.remove_peer`, re-renders, and publishes `peer_revoked` with severity `low`.
- `peer qr NAME` can only work while the private key is still known, so either drop it or make it re-issue keys (`--rotate`). Pick one and write the decision down.
- Configuration comes from a `pydantic-settings` model: `NETGUARD_STATE_DIR`, the interface, the endpoint and the network.

**Check.** `uv run netguard peer add phone --psk` in the server namespace prints a QR code, and `peer list` shows the new peer.

### Day 14: Handshake events

**Goal.** Emit `handshake` events without flooding the bus.

**Steps.** A small loop in `vpn/monitor.py` polls `latest_handshakes()` every 10 s. WireGuard re-handshakes about every 2 minutes while traffic flows, so emit only when a peer **changes state**: from stale (more than 180 s, or 0) to fresh, `detail={"state": "up"}`, and from fresh to stale, `{"state": "down"}`. Translate the public key to the peer name through the store.

**Tests.** Feed a scripted series of `latest_handshakes` results with a fake clock, and assert the exact events produced.

**Check.** On the namespaces, bringing the client's `wg0` down and up gives exactly one `down` and one `up` event.

### Day 15: Namespace integration test

**Goal.** The Day 2 script, rewritten as a pytest fixture that drives *your* code.

**Code sketch** (`tests/integration/conftest.py`):

```python
needs_root = pytest.mark.skipif(
    os.geteuid() != 0 or subprocess.run(["modprobe", "-n", "wireguard"]).returncode != 0,
    reason="needs root and the wireguard module",
)


@pytest.fixture
def netns_pair() -> Iterator[NetnsPair]:
    pair = NetnsPair.create(prefix=f"ngt{os.getpid() % 10000}")  # unique names
    try:
        yield pair
    finally:
        pair.destroy()  # always clean up, even on failure
```

Tests:
1. `peer add` through your code in `srv`, bring the client up in `cli` from the rendered config, and ping `10.8.0.1`.
2. `peer revoke`, and the ping fails within 3 s.
3. A second peer added live does not interrupt a running `ping -i 0.2` from the first (zero lost packets).

**Check.** `make test-integration` passes locally. In CI, add a separate job that runs it with `sudo` on `ubuntu-24.04`. GitHub runners have the module.

### Day 16: Real deployment and the phase check (buffer day)

**Goal.** A real phone uses the VPN.

**Steps**
1. Add `deploy/docker/Dockerfile.server`, based on `python:3.12-slim` with `wireguard-tools`, `iproute2` and `nftables`. Run it with `--cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 -p 51820:51820/udp`. The host must have the kernel module.
2. Add `deploy/systemd/netguard-server.service` for the Pi: it runs `netguard server up` (`ip link add`, `wg set` with the key and port, addresses, then `sync`) and `netguard server monitor`.
3. On EC2 (t3.micro with Ubuntu 24.04), open UDP 51820 in the security group, deploy, run `peer add phone`, and scan the QR code with the WireGuard app.
4. Temporary NAT so browsing works before Phase 2: `nft add rule ip nat postrouting ip saddr 10.8.0.0/24 oifname ens5 masquerade`. Phase 2 replaces it.

**Check.** On the phone, whatismyip.com shows the EC2 address. `peer revoke phone` stops browsing within seconds, and the integration tests pass. **Phase 1 is done.** Write the resume line into `docs/notes/resume.md`, with any numbers you measured.
