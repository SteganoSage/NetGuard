"""Phase 1, Day 15: the VPN core against a real kernel WireGuard interface."""

import shutil
import subprocess
import time
from pathlib import Path

import pytest

from netguard.events import read_events
from tests.integration.conftest import SERVER_LAN_IP, Lab


def setup_server(lab: Lab) -> None:
    lab.netguard("server", "init", "--endpoint", f"{SERVER_LAN_IP}:51820")
    lab.netguard("server", "up")


def add_peer(lab: Lab, name: str, tmp_path: Path) -> Path:
    out = tmp_path / f"{name}.conf"
    lab.netguard("peer", "add", name, "--no-qr", "--out", str(out))
    return out


def test_peer_reaches_server_through_the_tunnel(lab: Lab, tmp_path: Path) -> None:
    setup_server(lab)
    lab.client_up(add_peer(lab, "phone", tmp_path))

    assert lab.ping(), "client could not reach 10.8.0.1 through the tunnel"

    shown = lab.run(lab.srv, "wg", "show", "wg0", "latest-handshakes").stdout
    assert shown.strip() and not shown.strip().endswith("\t0"), "no handshake recorded"


def test_handshake_monitor_reports_the_peer_up(lab: Lab, tmp_path: Path) -> None:
    setup_server(lab)
    lab.client_up(add_peer(lab, "phone", tmp_path))
    assert lab.ping()

    lab.netguard("server", "monitor", "--once")
    handshakes = [e for e in read_events(lab.state / "events.jsonl") if e.kind == "handshake"]
    assert [(e.subject, e.detail["state"]) for e in handshakes] == [("phone", "up")]


def test_revoke_cuts_the_peer_off(lab: Lab, tmp_path: Path) -> None:
    setup_server(lab)
    lab.client_up(add_peer(lab, "phone", tmp_path))
    assert lab.ping()

    lab.netguard("peer", "revoke", "phone", "--yes")
    started = time.monotonic()
    assert not lab.ping(count=3, wait=1), "a revoked peer still reaches the server"
    assert time.monotonic() - started < 5
    assert lab.run(lab.srv, "wg", "show", "wg0", "peers").stdout.strip() == ""


def test_live_add_does_not_interrupt_existing_peer(lab: Lab, tmp_path: Path) -> None:
    setup_server(lab)
    lab.client_up(add_peer(lab, "phone", tmp_path))
    assert lab.ping()

    pinger = subprocess.Popen(
        ["ip", "netns", "exec", lab.cli, "ping", "-i", "0.2", "-c", "25", "10.8.0.1"],
        stdout=subprocess.PIPE,
        text=True,
    )
    time.sleep(1)
    add_peer(lab, "laptop", tmp_path)
    add_peer(lab, "tablet", tmp_path)
    out, _ = pinger.communicate(timeout=30)
    assert " 0% packet loss" in out, out


def test_up_is_idempotent_and_down_cleans_up(lab: Lab, tmp_path: Path) -> None:
    setup_server(lab)
    add_peer(lab, "phone", tmp_path)
    lab.netguard("server", "up")  # second run: same result, no error
    assert len(lab.run(lab.srv, "wg", "show", "wg0", "peers").stdout.split()) == 1

    lab.netguard("server", "down")
    assert lab.run(lab.srv, "ip", "link", "show", "dev", "wg0", check=False).returncode != 0
    assert "was not up" in lab.netguard("server", "down").stdout

    lab.netguard("server", "up")  # comes back with its peer from the store
    assert len(lab.run(lab.srv, "wg", "show", "wg0", "peers").stdout.split()) == 1


def test_firewall_installs_and_removes_its_table(lab: Lab, tmp_path: Path) -> None:
    if shutil.which("nft") is None:
        pytest.skip("needs nftables")
    lab.netguard("server", "init", "--endpoint", f"{SERVER_LAN_IP}:51820")
    lab.netguard("server", "up", "--wan", "lo")
    ruleset = lab.run(lab.srv, "nft", "list", "table", "inet", "netguard_wg0").stdout
    assert 'oifname "lo" masquerade' in ruleset
    lab.netguard("server", "up", "--masquerade", "lo")  # the Phase 1 spelling still works
    lab.netguard("server", "down")
    assert "netguard_wg0" not in lab.run(lab.srv, "nft", "list", "tables").stdout
