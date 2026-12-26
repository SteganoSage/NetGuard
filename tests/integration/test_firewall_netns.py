"""Phase 2, Day 20: the server's nftables ruleset on real kernel WireGuard and nftables."""

import shutil
import subprocess
import sys
import textwrap
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from tests.integration.conftest import SERVER_LAN_IP, Lab


@pytest.fixture(autouse=True)
def _needs_nft() -> None:
    if shutil.which("nft") is None:
        pytest.skip("needs nftables")


def add_peer(lab: Lab, name: str, tmp_path: Path) -> Path:
    out = tmp_path / f"{name}.conf"
    lab.netguard("peer", "add", name, "--no-qr", "--out", str(out))
    return out


def test_every_ruleset_variant_passes_nft_check(lab: Lab) -> None:
    lab.netguard("server", "init", "--endpoint", f"{SERVER_LAN_IP}:51820")
    variants = [
        [],
        ["--wan", "eth0"],
        ["--wan", "eth0", "--allow-peer-to-peer", "--ssh-port", "0", "--no-filter-input"],
    ]
    for args in variants:
        text = lab.netguard("server", "firewall", *args).stdout
        res = subprocess.run(
            ["ip", "netns", "exec", lab.srv, "nft", "-c", "-f", "/dev/stdin"],
            input=text, capture_output=True, text=True, check=False,
        )  # fmt: skip
        assert res.returncode == 0, f"nft -c rejected {args}: {res.stderr}"


def test_peers_are_isolated_unless_allowed(lab: Lab, tmp_path: Path) -> None:
    """Day 20 check: a second peer cannot ping the phone's tunnel IP."""
    lab.netguard("server", "init", "--endpoint", f"{SERVER_LAN_IP}:51820")
    lab.netguard("server", "up", "--forward")
    lab.client_up(add_peer(lab, "phone", tmp_path))  # 10.8.0.2
    laptop = lab.add_client()
    lab.client_up(add_peer(lab, "laptop", tmp_path), ns=laptop)  # 10.8.0.3
    assert lab.ping() and lab.ping(ns=laptop), "both peers reach the server"

    assert not lab.ping("10.8.0.2", count=3, wait=1, ns=laptop), "laptop reached the phone"

    # Positive control: the same path works once peer-to-peer is allowed,
    # so the failure above is the firewall and not a broken test setup.
    lab.netguard("server", "up", "--forward", "--allow-peer-to-peer")
    assert lab.ping("10.8.0.2", ns=laptop), "peer-to-peer allowed, but no path"


SERVICES = textwrap.dedent("""
    import socket, sys, threading
    def serve_udp(s):
        while True:
            data, peer = s.recvfrom(512); s.sendto(data, peer)
    def serve_tcp(s):
        while True:
            c, _ = s.accept(); c.sendall(b"hi"); c.close()
    for kind, host, port in (a.split(":") for a in sys.argv[1:]):
        if kind == "udp":
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((host, int(port)))
            target = serve_udp
        else:
            s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, int(port))); s.listen()
            target = serve_tcp
        threading.Thread(target=target, args=(s,), daemon=True).start()
    print("ready", flush=True)  # only once every socket is bound
    threading.Event().wait()
""")

PROBE = textwrap.dedent("""
    import socket, sys
    kind, host, port = sys.argv[1].split(":")
    try:
        if kind == "udp":
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5)
            s.sendto(b"x", (host, int(port))); s.recvfrom(512)
        else:
            socket.create_connection((host, int(port)), timeout=1.5).recv(2)
        print("open")
    except OSError:
        print("closed")
""")


@pytest.fixture
def services(lab: Lab) -> Iterator[Callable[[], None]]:
    """Stand-ins on the server: DNS on the tunnel address, and TCP services on both sides.

    Call it after `server up`, once the tunnel address exists.
    """
    procs: list[subprocess.Popen[str]] = []

    def start() -> None:
        proc = subprocess.Popen(
            ["ip", "netns", "exec", lab.srv, sys.executable, "-c", SERVICES,
             "udp:10.8.0.1:53", "tcp:10.8.0.1:2222", "tcp:0.0.0.0:22", "tcp:192.168.50.1:8080"],
            stdout=subprocess.PIPE, text=True,
        )  # fmt: skip
        procs.append(proc)
        assert proc.stdout is not None and proc.stdout.readline().strip() == "ready", (
            "the stand-in services did not start"
        )

    yield start
    for proc in procs:
        proc.kill()
        proc.wait()


def probe(lab: Lab, target: str) -> str:
    return lab.run(lab.cli, sys.executable, "-c", PROBE, target).stdout.strip()


def test_peers_reach_only_dns_and_ping_on_the_server(
    lab: Lab, tmp_path: Path, services: Callable[[], None]
) -> None:
    lab.netguard("server", "init", "--endpoint", f"{SERVER_LAN_IP}:51820")
    lab.netguard("server", "up")
    services()
    lab.client_up(add_peer(lab, "phone", tmp_path))
    assert lab.ping()

    assert probe(lab, "udp:10.8.0.1:53") == "open"  # DNSentinel's port, through the tunnel
    assert probe(lab, "tcp:10.8.0.1:2222") == "closed"  # anything else on the tunnel address
    assert probe(lab, "tcp:10.8.0.1:22") == "closed"  # SSH is not reachable through the tunnel
    assert probe(lab, f"tcp:{SERVER_LAN_IP}:22") == "open"  # but is from outside
    assert probe(lab, f"tcp:{SERVER_LAN_IP}:8080") == "closed"  # filter_input: policy drop

    # Control: without the table, the same probes get through, so "closed" above is the firewall.
    lab.run(lab.srv, "nft", "delete", "table", "inet", "netguard_wg0")
    assert probe(lab, "tcp:10.8.0.1:2222") == "open"
    assert probe(lab, "tcp:10.8.0.1:22") == "open"
    assert probe(lab, f"tcp:{SERVER_LAN_IP}:8080") == "open"


def test_no_filter_input_opens_the_server_but_not_to_peers(
    lab: Lab, tmp_path: Path, services: Callable[[], None]
) -> None:
    lab.netguard("server", "init", "--endpoint", f"{SERVER_LAN_IP}:51820")
    lab.netguard("server", "up", "--no-filter-input")
    services()
    lab.client_up(add_peer(lab, "phone", tmp_path))
    assert lab.ping()

    assert probe(lab, f"tcp:{SERVER_LAN_IP}:8080") == "open"
    assert probe(lab, "tcp:10.8.0.1:2222") == "closed"
