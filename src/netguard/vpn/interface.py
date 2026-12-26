"""Bring the server's WireGuard interface up and down.

This is what ``wg-quick up`` does for a server, in steps you can test:

1. ``ip link add dev wg0 type wireguard`` (only if it does not exist yet)
2. ``wg set wg0 listen-port 51820 private-key /var/lib/netguard/server.key``
3. ``ip address replace 10.8.0.1/24 dev wg0``
4. ``ip link set dev wg0 mtu 1420 up``
5. add every active peer from the store (``wg set ... peer ...``)
6. optionally: turn on IPv4 forwarding
7. apply the nftables ruleset (``netguard.vpn.firewall``): what peers may
   reach, peer isolation, NAT out of the WAN interface, MSS clamping

Every step is idempotent, so running ``up`` twice is safe.
"""

import subprocess
from collections.abc import Iterable
from contextlib import suppress
from pathlib import Path

from netguard._proc import Runner, ToolError, run_tool
from netguard.errors import NetGuardError
from netguard.vpn.firewall import FirewallPolicy, apply_script, removal_script
from netguard.vpn.peers import Peer
from netguard.vpn.server import ServerConfig
from netguard.vpn.wg import IFACE_RE, SyncResult, WireGuard

IP_FORWARD = Path("/proc/sys/net/ipv4/ip_forward")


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
        firewall: FirewallPolicy | None = None,
    ) -> SyncResult:
        """Bring the interface up. ``firewall=None`` leaves nftables alone."""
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
        if firewall is not None:
            self._nft(apply_script(server, self.iface, firewall))
        return result

    def down(self) -> bool:
        """Remove the interface and NetGuard's ruleset. Returns whether the interface existed."""
        existed = self.exists()
        if existed:
            self._ip("link", "del", "dev", self.iface)
        try:
            self._nft(removal_script(self.iface))
        except ToolError as e:
            if "is not installed" not in e.reason:
                raise  # without nft there can be no ruleset to remove
        return existed

    def _enable_forwarding(self) -> None:
        try:
            self._ip_forward_path.write_text("1\n")
        except OSError as e:
            raise NetGuardError(
                f"cannot enable IPv4 forwarding ({e}). In Docker, pass "
                "--sysctl net.ipv4.ip_forward=1 instead of --forward."
            ) from e
