import os
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from netguard.cli import app
from netguard.events import read_events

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
