"""Two network namespaces joined by a veth pair: a VPN server and a client.

These tests need root and the WireGuard kernel module, and skip themselves
otherwise. Run them with ``make test-integration`` (sudo) or, without touching
the host's network at all, ``make test-integration-docker``.
"""

import configparser
import os
import shutil
import subprocess
import sys
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

SERVER_LAN_IP = "192.168.50.1"
CLIENT_LAN_IP = "192.168.50.2"

pytestmark = pytest.mark.integration


def sh(
    *argv: str, check: bool = True, stdin: str | None = None, timeout: float = 30
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        list(argv), input=stdin, capture_output=True, text=True, timeout=timeout, check=False
    )
    if check and res.returncode != 0:
        raise AssertionError(f"{' '.join(argv)} failed ({res.returncode}): {res.stderr.strip()}")
    return res


def _skip_reason() -> str | None:
    if os.geteuid() != 0:
        return "needs root (make test-integration, or make test-integration-docker)"
    for tool in ("ip", "wg", "ping"):
        if shutil.which(tool) is None:
            return f"needs the {tool} tool"
    return None


@dataclass
class Lab:
    srv: str
    cli: str
    state: Path

    def run(self, ns: str, *argv: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return sh("ip", "netns", "exec", ns, *argv, check=check)

    def netguard(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        """Run the real CLI inside the server namespace."""
        return self.run(
            self.srv,
            sys.executable,
            "-m",
            "netguard",
            "--state-dir",
            str(self.state),
            *args,
            check=check,
        )

    def ping(self, target: str = "10.8.0.1", count: int = 2, wait: int = 2) -> bool:
        res = self.run(self.cli, "ping", "-c", str(count), "-W", str(wait), target, check=False)
        return res.returncode == 0

    def client_up(self, config_path: Path) -> None:
        """Bring up the client from a rendered config, the way wg-quick would.

        Only 10.8.0.0/24 is routed into the tunnel here, not 0.0.0.0/0, so the
        test does not need wg-quick's policy routing.
        """
        cfg = configparser.ConfigParser()
        cfg.optionxform = str  # type: ignore[assignment, method-assign]
        cfg.read_string(config_path.read_text())
        iface, peer = cfg["Interface"], cfg["Peer"]

        secrets_dir = config_path.parent / "client-secrets"
        secrets_dir.mkdir(mode=0o700, exist_ok=True)
        key_file = secrets_dir / "private.key"
        key_file.write_text(iface["PrivateKey"])
        args = [
            "wg", "set", "wg0", "private-key", str(key_file),
            "peer", peer["PublicKey"], "endpoint", peer["Endpoint"],
            "allowed-ips", "10.8.0.0/24", "persistent-keepalive", "25",
        ]  # fmt: skip
        if "PresharedKey" in peer:
            psk_file = secrets_dir / "psk"
            psk_file.write_text(peer["PresharedKey"])
            args += ["preshared-key", str(psk_file)]

        sh("ip", "-n", self.cli, "link", "add", "dev", "wg0", "type", "wireguard")
        self.run(self.cli, *args)
        sh("ip", "-n", self.cli, "address", "add", iface["Address"], "dev", "wg0")
        sh("ip", "-n", self.cli, "link", "set", "dev", "wg0", "mtu", iface["MTU"], "up")
        sh("ip", "-n", self.cli, "route", "add", "10.8.0.0/24", "dev", "wg0")


@pytest.fixture
def lab(tmp_path: Path) -> Iterator[Lab]:
    reason = _skip_reason()
    if reason:
        pytest.skip(reason)
    tag = uuid.uuid4().hex[:6]
    srv, cli = f"ngt-s-{tag}", f"ngt-c-{tag}"
    veth_s, veth_c = f"vs{tag}", f"vc{tag}"
    try:
        sh("ip", "netns", "add", srv)
        sh("ip", "netns", "add", cli)
        sh("ip", "link", "add", veth_s, "type", "veth", "peer", "name", veth_c)
        sh("ip", "link", "set", veth_s, "netns", srv)
        sh("ip", "link", "set", veth_c, "netns", cli)
        for ns, dev, addr in ((srv, veth_s, SERVER_LAN_IP), (cli, veth_c, CLIENT_LAN_IP)):
            sh("ip", "-n", ns, "address", "add", f"{addr}/24", "dev", dev)
            sh("ip", "-n", ns, "link", "set", dev, "up")
            sh("ip", "-n", ns, "link", "set", "lo", "up")
        probe = sh("ip", "-n", srv, "link", "add", "probe0", "type", "wireguard", check=False)
        if probe.returncode != 0:
            pytest.skip(f"WireGuard kernel module not available: {probe.stderr.strip()}")
        sh("ip", "-n", srv, "link", "del", "probe0")

        yield Lab(srv=srv, cli=cli, state=tmp_path / "state")
    finally:
        for ns in (srv, cli):  # deleting a namespace removes every link inside it
            sh("ip", "netns", "del", ns, check=False)
