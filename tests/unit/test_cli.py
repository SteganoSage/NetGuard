import os
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from netguard.cli import app
from netguard.events import read_events
from tests.unit.dnsentinel_fake import QUERY_LINES, FakeDnsentinel, in_thread, socket_dir

runner = CliRunner()


def invoke(state: Path, *args: str) -> Result:
    return runner.invoke(app, ["--state-dir", str(state), "--no-apply", *args])


def test_full_peer_lifecycle(tmp_path: Path) -> None:
    r = invoke(tmp_path, "server", "init", "--endpoint", "vpn.example.com:51820")
    assert r.exit_code == 0, r.output

    r = invoke(tmp_path, "peer", "add", "phone", "--no-qr")
    assert r.exit_code == 0, r.output
    assert "[Interface]" in r.stdout and "PrivateKey" in r.stdout

    r = invoke(tmp_path, "peer", "list")
    assert r.exit_code == 0, r.output
    assert "phone" in r.stdout and "10.8.0.2" in r.stdout and "active" in r.stdout

    r = invoke(tmp_path, "peer", "revoke", "phone", "--yes")
    assert r.exit_code == 0, r.output

    r = invoke(tmp_path, "peer", "list", "--all")
    assert "revoked" in r.stdout

    kinds = [e.kind for e in read_events(tmp_path / "events.jsonl")]
    assert kinds == ["peer_added", "peer_revoked"]
    assert (tmp_path / "wg0.conf").exists()


def test_peer_add_before_server_init(tmp_path: Path) -> None:
    r = invoke(tmp_path, "peer", "add", "phone")
    assert r.exit_code == 1
    assert "server init" in r.output


def test_out_and_png_files_are_private(tmp_path: Path) -> None:
    invoke(tmp_path, "server", "init", "--endpoint", "vpn.example.com:51820")
    out, png = tmp_path / "phone.conf", tmp_path / "phone.png"
    r = invoke(tmp_path, "peer", "add", "phone", "--no-qr", "--out", str(out), "--png", str(png))
    assert r.exit_code == 0, r.output
    assert "PrivateKey" not in r.stdout  # went to the file instead
    for f in (out, png):
        assert f.stat().st_mode & 0o777 == 0o600


def test_invalid_peer_name_is_a_clean_error(tmp_path: Path) -> None:
    invoke(tmp_path, "server", "init", "--endpoint", "vpn.example.com:51820")
    r = invoke(tmp_path, "peer", "add", "My Phone")
    assert r.exit_code == 1
    assert "invalid peer name" in r.output


@pytest.mark.skipif(os.geteuid() == 0, reason="checks the non-root error")
def test_server_up_needs_root(tmp_path: Path) -> None:
    runner.invoke(app, ["--state-dir", str(tmp_path), "server", "init", "--endpoint", "h:1"])
    r = runner.invoke(app, ["--state-dir", str(tmp_path), "server", "up"])
    assert r.exit_code == 1
    assert "needs root" in r.output


def test_server_up_refuses_no_apply(tmp_path: Path) -> None:
    r = invoke(tmp_path, "server", "up")
    assert r.exit_code == 1
    assert "--no-apply" in r.output


# -- DNS ----------------------------------------------------------------------


def test_client_dns_defaults_to_dnsentinel_on_the_tunnel(tmp_path: Path) -> None:
    invoke(tmp_path, "server", "init", "--endpoint", "vpn.example.com:51820")
    r = invoke(tmp_path, "peer", "add", "phone", "--no-qr")
    assert "DNS = 10.8.0.1\n" in r.stdout


def test_client_dns_can_be_overridden(tmp_path: Path) -> None:
    invoke(
        tmp_path, "server", "init", "--endpoint", "h:51820", "--dns", "9.9.9.9", "--dns", "1.1.1.1"
    )
    r = invoke(tmp_path, "peer", "add", "phone", "--no-qr")
    assert "DNS = 9.9.9.9, 1.1.1.1\n" in r.stdout


def test_dns_config(tmp_path: Path) -> None:
    invoke(
        tmp_path,
        "server",
        "init",
        "--endpoint",
        "vpn.example.com:51820",
        "--network",
        "10.7.0.0/24",
    )
    r = invoke(tmp_path, "dns", "config")
    assert r.exit_code == 0, r.output
    assert 'udp: "10.7.0.1:53"' in r.stdout

    out = tmp_path / "dns" / "dnsentinel.yaml"
    r = invoke(tmp_path, "dns", "config", "--out", str(out), "--blocklist", "config/lists/x.txt")
    assert r.exit_code == 0, r.output
    assert (out.stat().st_mode & 0o777) == 0o644
    assert "- config/lists/x.txt" in out.read_text()
    assert "PrivateKey" not in out.read_text() and "server.key" not in out.read_text()


def test_dns_config_refuses_bad_paths(tmp_path: Path) -> None:
    invoke(tmp_path, "server", "init", "--endpoint", "vpn.example.com:51820")
    r = invoke(tmp_path, "dns", "config", "--blocklist", "a b.txt")
    assert r.exit_code == 1 and "may only use" in r.output


def test_dns_watch_names_the_peer(tmp_path: Path) -> None:
    invoke(tmp_path, "server", "init", "--endpoint", "vpn.example.com:51820")
    invoke(tmp_path, "peer", "add", "phone", "--no-qr")  # 10.8.0.2
    lines = [line.replace("172.18.0.1", "10.8.0.2") for line in QUERY_LINES]
    with socket_dir() as d, in_thread(FakeDnsentinel(d / "e.sock", lines=lines)):
        r = invoke(tmp_path, "dns", "watch", "--socket", str(d / "e.sock"), "--count", "5")
    assert r.exit_code == 0, r.output
    rows = r.stdout.splitlines()
    assert len(rows) == 5
    assert all("  phone  " in row for row in rows)
    assert "github.com" in rows[2]
    assert "BLOCKED (dynamic_rule" in rows[4] and "blocked.netguard.test" in rows[4]


def test_dns_watch_json_without_a_peer_store(tmp_path: Path) -> None:
    with socket_dir() as d, in_thread(FakeDnsentinel(d / "e.sock", lines=QUERY_LINES[:2])):
        r = invoke(
            tmp_path, "dns", "watch", "--socket", str(d / "e.sock"), "--count", "2", "--json"
        )
    assert r.exit_code == 0, r.output
    assert r.stdout.count('"client":"172.18.0.1"') == 2
    assert not (tmp_path / "peers.db").exists()  # watching never creates a store


def test_dns_ping(tmp_path: Path) -> None:
    with socket_dir() as d:
        with in_thread(FakeDnsentinel(d / "e.sock")):
            r = invoke(tmp_path, "dns", "ping", "--socket", str(d / "e.sock"))
        assert r.exit_code == 0, r.output
        assert "DNSentinel answered" in r.stdout

        r = invoke(tmp_path, "dns", "ping", "--socket", str(d / "e.sock"))
        assert r.exit_code == 1 and "cannot connect" in r.output


# -- firewall -----------------------------------------------------------------


def test_server_firewall_prints_the_ruleset(tmp_path: Path) -> None:
    invoke(tmp_path, "server", "init", "--endpoint", "vpn.example.com:51820")
    r = invoke(tmp_path, "server", "firewall", "--wan", "ens5", "--ssh-port", "2222")
    assert r.exit_code == 0, r.output
    assert r.stdout.startswith("# Generated by NetGuard")
    assert 'oifname "ens5" masquerade' in r.stdout and "tcp dport 2222 accept" in r.stdout

    r = invoke(tmp_path, "server", "firewall", "--allow-peer-to-peer", "--ssh-port", "0")
    assert 'iifname "wg0" oifname "wg0" accept' in r.stdout
    assert "masquerade" not in r.stdout and "tcp dport" not in r.stdout


def test_server_firewall_refuses_a_bad_wan(tmp_path: Path) -> None:
    invoke(tmp_path, "server", "init", "--endpoint", "vpn.example.com:51820")
    r = invoke(tmp_path, "server", "firewall", "--wan", "eth0; drop")
    assert r.exit_code == 1 and "invalid WAN interface" in r.output


def test_server_up_rejects_wan_without_firewall(tmp_path: Path) -> None:
    r = runner.invoke(
        app, ["--state-dir", str(tmp_path), "server", "up", "--wan", "eth0", "--no-firewall"]
    )
    assert r.exit_code == 1 and "needs the firewall" in r.output


def test_server_up_rejects_conflicting_masquerade(tmp_path: Path) -> None:
    r = runner.invoke(
        app,
        ["--state-dir", str(tmp_path), "server", "up", "--wan", "eth0", "--masquerade", "ens5"],
    )
    assert r.exit_code == 1 and "old name for --wan" in r.output
