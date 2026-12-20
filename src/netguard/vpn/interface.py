"""Bring the server's WireGuard interface up and down.

This is what ``wg-quick up`` does for a server, in steps you can test:

1. ``ip link add dev wg0 type wireguard`` (only if it does not exist yet)
2. ``wg set wg0 listen-port 51820 private-key /var/lib/netguard/server.key``
3. ``ip address replace 10.8.0.1/24 dev wg0``
4. ``ip link set dev wg0 mtu 1420 up``
5. add every active peer from the store (``wg set ... peer ...``)
6. optionally: turn on IPv4 forwarding and masquerade tunnel traffic out of
   the WAN interface. This NAT is temporary; Phase 2 replaces it with the full
   nftables ruleset (forwarding policy, peer isolation, MSS clamping).

Every step is idempotent, so running ``up`` twice is safe.
"""

import re
import subprocess
from collections.abc import Iterable
from contextlib import suppress
from ipaddress import IPv4Network
from pathlib import Path

from netguard._proc import Runner, ToolError, run_tool
from netguard.errors import NetGuardError
from netguard.vpn.peers import Peer
from netguard.vpn.server import ServerConfig
from netguard.vpn.wg import IFACE_RE, SyncResult, WireGuard

IP_FORWARD = Path("/proc/sys/net/ipv4/ip_forward")


def nat_table(iface: str) -> str:
    return "netguard_nat_" + re.sub(r"[^A-Za-z0-9_]", "_", iface)


def nat_ruleset(table: str, network: IPv4Network, wan: str) -> str:
    """An nft script that replaces the NAT table atomically.

    Declaring the table, deleting it and declaring it again in one ``nft -f``
    run is the standard idiom: it never fails, whether or not the table exists.
    """
    if not IFACE_RE.fullmatch(wan):
        raise NetGuardError(f"invalid WAN interface name {wan!r}")
    return (
        f"table ip {table}\n"
        f"delete table ip {table}\n"
        f"table ip {table} {{\n"
        "    chain postrouting {\n"
        "        type nat hook postrouting priority srcnat; policy accept;\n"
        f'        ip saddr {network} oifname "{wan}" masquerade\n'
        "    }\n"
        "}\n"
    )


def nat_removal(table: str) -> str:
    return f"table ip {table}\ndelete table ip {table}\n"


class ServerInterface:
    def __init__(
        self,
        iface: str = "wg0",
        run: Runner = subprocess.run,
        ip_forward_path: Path = IP_FORWARD,
    ) -> None:
        if not IFACE_RE.fullmatch(iface):
            raise ValueError(f"invalid interface name {iface!r}")
        self.iface = iface
        self._run_fn = run
        self._ip_forward_path = ip_forward_path

    def _ip(self, *args: str) -> str:
        return run_tool(self._run_fn, ["ip", *args], missing_hint="(apt install iproute2)")

    def _nft(self, script: str) -> None:
        run_tool(
            self._run_fn,
            ["nft", "-f", "/dev/stdin"],
            stdin=script,
            missing_hint="(apt install nftables)",
        )

    def exists(self) -> bool:
        try:
            self._ip("link", "show", "dev", self.iface)
        except ToolError as e:
            if "does not exist" in e.reason or "Cannot find device" in e.reason:
                return False
            raise
        return True

    def up(
        self,
        server: ServerConfig,
        private_key_file: Path,
        wg: WireGuard,
        peers: Iterable[Peer],
        *,
        forward: bool = False,
        masquerade: str | None = None,
    ) -> SyncResult:
        created = False
        if not self.exists():
            self._ip("link", "add", "dev", self.iface, "type", "wireguard")
            created = True
        try:
            wg.configure(private_key_file, server.listen_port)
            self._ip(
                "address",
                "replace",
                f"{server.address}/{server.network.prefixlen}",
                "dev",
                self.iface,
            )
            self._ip("link", "set", "dev", self.iface, "mtu", str(server.mtu), "up")
            result = wg.sync(peers)
        except BaseException:
            if created:  # do not leave a half-configured interface behind
                with suppress(ToolError):
                    self._ip("link", "del", "dev", self.iface)
            raise
        if forward:
            self._enable_forwarding()
        if masquerade is not None:
            self._nft(nat_ruleset(nat_table(self.iface), server.network, masquerade))
        return result

    def down(self) -> bool:
        """Remove the interface and the NAT table. Returns whether the interface existed."""
        existed = self.exists()
        if existed:
            self._ip("link", "del", "dev", self.iface)
        try:
            self._nft(nat_removal(nat_table(self.iface)))
        except ToolError as e:
            if "is not installed" not in e.reason:
                raise  # without nft there can be no NAT table to remove
        return existed

    def _enable_forwarding(self) -> None:
        try:
            self._ip_forward_path.write_text("1\n")
        except OSError as e:
            raise NetGuardError(
                f"cannot enable IPv4 forwarding ({e}). In Docker, pass "
                "--sysctl net.ipv4.ip_forward=1 instead of --forward."
            ) from e
