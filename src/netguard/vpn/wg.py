"""A thin wrapper over the ``wg`` tool.

Every call goes through :meth:`WireGuard._run`, as an argument list (never a
shell). The runner can be swapped for a fake in tests. Secrets go on stdin,
never in the argument list, which anyone can read with ``ps``.

Changes are made live with ``wg set``, so adding or removing one peer never
drops another peer's session. Later this can move to pyroute2 and netlink.
"""

import re
import subprocess
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from ipaddress import IPv4Address

from netguard.errors import NetGuardError
from netguard.vpn.peers import Peer

IFACE_RE = re.compile(r"^[A-Za-z0-9_=+.-]{1,15}$")

Runner = Callable[..., subprocess.CompletedProcess[str]]


class WgError(NetGuardError):
    def __init__(self, args: Sequence[str], reason: str) -> None:
        super().__init__(f"`wg {' '.join(args)}` failed: {reason or 'no error output'}")


@dataclass(frozen=True)
class SyncResult:
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)


class WireGuard:
    def __init__(
        self, iface: str = "wg0", run: Runner = subprocess.run, wg_bin: str = "wg"
    ) -> None:
        if not IFACE_RE.fullmatch(iface):
            raise ValueError(f"invalid interface name {iface!r}")
        self.iface = iface
        self._run_fn = run
        self._wg = wg_bin

    def _run(self, *args: str, stdin: str | None = None) -> str:
        try:
            res = self._run_fn(
                [self._wg, *args],
                input=stdin,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except FileNotFoundError as e:
            raise WgError(args, "the wg tool is not installed (apt install wireguard-tools)") from e
        except subprocess.TimeoutExpired as e:
            raise WgError(args, "timed out") from e
        if res.returncode != 0:
            raise WgError(args, res.stderr.strip())
        return res.stdout

    def add_peer(self, public_key: str, tunnel_ip: IPv4Address, psk: str | None = None) -> None:
        """Add or update a peer. Running it twice is harmless."""
        args = ["set", self.iface, "peer", public_key, "allowed-ips", f"{tunnel_ip}/32"]
        if psk:
            args += ["preshared-key", "/dev/stdin"]  # wg reads the PSK from a file
        self._run(*args, stdin=psk)

    def remove_peer(self, public_key: str) -> None:
        self._run("set", self.iface, "peer", public_key, "remove")

    def peers(self) -> set[str]:
        return {line for line in self._run("show", self.iface, "peers").splitlines() if line}

    def latest_handshakes(self) -> dict[str, int]:
        """Public key to the UNIX time of its last handshake (0 means never)."""
        result: dict[str, int] = {}
        for line in self._run("show", self.iface, "latest-handshakes").splitlines():
            parts = line.split("\t")
            if len(parts) == 2:
                result[parts[0]] = int(parts[1])
        return result

    def sync(self, desired: Iterable[Peer]) -> SyncResult:
        """Make the live interface match the store: ensure every active peer, remove the rest."""
        want = {p.public_key: p for p in desired if p.active}
        have = self.peers()
        result = SyncResult()
        for pub, peer in want.items():
            self.add_peer(pub, peer.tunnel_ip, peer.psk)
            if pub not in have:
                result.added.append(peer.name)
        for pub in sorted(have - want.keys()):
            self.remove_peer(pub)
            result.removed.append(pub)
        return result
