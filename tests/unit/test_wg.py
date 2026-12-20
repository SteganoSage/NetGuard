import subprocess
from datetime import UTC, datetime
from ipaddress import IPv4Address
from typing import Any

import pytest

from netguard.vpn.peers import Peer
from netguard.vpn.wg import WgError, WireGuard
from tests.conftest import fixed_key
from tests.unit.fakes import FakeRunner

PUB = fixed_key(1)
PSK = fixed_key(2)
IP = IPv4Address("10.8.0.2")


def test_add_peer_without_psk() -> None:
    run = FakeRunner()
    WireGuard("wg0", run=run).add_peer(PUB, IP)
    assert run.calls == [(["wg", "set", "wg0", "peer", PUB, "allowed-ips", "10.8.0.2/32"], None)]


def test_psk_goes_on_stdin_never_in_argv() -> None:
    run = FakeRunner()
    WireGuard("wg0", run=run).add_peer(PUB, IP, PSK)
    argv, stdin = run.calls[0]
    assert argv[-2:] == ["preshared-key", "/dev/stdin"]
    assert PSK not in argv
    assert stdin == PSK


def test_remove_peer() -> None:
    run = FakeRunner()
    WireGuard("wg0", run=run).remove_peer(PUB)
    assert run.argvs == [["wg", "set", "wg0", "peer", PUB, "remove"]]


def test_latest_handshakes_parsing() -> None:
    out = f"{fixed_key(1)}\t1766140000\n{fixed_key(2)}\t0\n"
    run = FakeRunner({("show", "wg0", "latest-handshakes"): out})
    assert WireGuard("wg0", run=run).latest_handshakes() == {
        fixed_key(1): 1766140000,
        fixed_key(2): 0,
    }


def test_failure_raises_with_stderr() -> None:
    run = FakeRunner(fail="set")
    with pytest.raises(WgError, match="set failed"):
        WireGuard("wg0", run=run).remove_peer(PUB)


def test_missing_wg_binary() -> None:
    def run(*_: Any, **__: Any) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("wg")

    with pytest.raises(WgError, match="wireguard-tools"):
        WireGuard("wg0", run=run).peers()


@pytest.mark.parametrize("iface", ["", "wg0; rm -rf /", "a" * 16, "wg 0"])
def test_rejects_bad_interface_names(iface: str) -> None:
    with pytest.raises(ValueError):
        WireGuard(iface)


def _peer(n: int, name: str, active: bool = True) -> Peer:
    t = datetime(2026, 12, 19, tzinfo=UTC)
    return Peer(n, name, fixed_key(n), IPv4Address(f"10.8.0.{n}"), None, t, None if active else t)


def test_sync_adds_missing_and_removes_extra() -> None:
    stale = fixed_key(50)
    run = FakeRunner({("show", "wg0", "peers"): f"{fixed_key(2)}\n{stale}\n"})
    result = WireGuard("wg0", run=run).sync(
        [_peer(2, "kept"), _peer(3, "new"), _peer(4, "gone", False)]
    )
    assert result.added == ["new"]
    assert result.removed == [stale]
    assert ["wg", "set", "wg0", "peer", stale, "remove"] in run.argvs
    assert not any(fixed_key(4) in argv for argv in run.argvs)  # revoked peer never added
