from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path

import pytest

from netguard._proc import ToolError
from netguard.errors import NetGuardError
from netguard.vpn.firewall import FirewallPolicy
from netguard.vpn.interface import ServerInterface
from netguard.vpn.peers import Peer
from netguard.vpn.server import ServerConfig
from netguard.vpn.wg import WireGuard
from tests.conftest import fixed_key
from tests.unit.fakes import FakeRunner

SERVER = ServerConfig(endpoint="vpn.example.com:51820", public_key=fixed_key(1))
KEY = Path("/var/lib/netguard/server.key")
MISSING = {("ip", "link", "show", "dev", "wg0"): 'Device "wg0" does not exist.'}
PHONE = Peer(
    1, "phone", fixed_key(5), IPv4Address("10.8.0.2"), None, datetime(2026, 12, 20, tzinfo=UTC)
)


def make(run: FakeRunner, tmp_path: Path) -> tuple[ServerInterface, WireGuard]:
    return (
        ServerInterface("wg0", run=run, ip_forward_path=tmp_path / "ip_forward"),
        WireGuard("wg0", run=run),
    )


def test_up_creates_and_configures_in_order(tmp_path: Path) -> None:
    run = FakeRunner(errors=MISSING)
    iface, wg = make(run, tmp_path)
    result = iface.up(SERVER, KEY, wg, [PHONE])
    assert run.argvs == [
        ["ip", "link", "show", "dev", "wg0"],
        ["ip", "link", "add", "dev", "wg0", "type", "wireguard"],
        ["wg", "set", "wg0", "listen-port", "51820", "private-key", str(KEY)],
        ["ip", "address", "replace", "10.8.0.1/24", "dev", "wg0"],
        ["ip", "link", "set", "dev", "wg0", "mtu", "1420", "up"],
        ["wg", "show", "wg0", "peers"],
        ["wg", "set", "wg0", "peer", fixed_key(5), "allowed-ips", "10.8.0.2/32"],
    ]
    assert result.added == ["phone"]


def test_up_on_existing_interface_does_not_recreate_it(tmp_path: Path) -> None:
    run = FakeRunner()
    iface, wg = make(run, tmp_path)
    iface.up(SERVER, KEY, wg, [])
    assert ["ip", "link", "add", "dev", "wg0", "type", "wireguard"] not in run.argvs


def test_failed_up_removes_the_interface_it_created(tmp_path: Path) -> None:
    run = FakeRunner(errors=MISSING, fail="address")
    iface, wg = make(run, tmp_path)
    with pytest.raises(ToolError):
        iface.up(SERVER, KEY, wg, [])
    assert run.argvs[-1] == ["ip", "link", "del", "dev", "wg0"]


def test_failed_up_leaves_a_pre_existing_interface_alone(tmp_path: Path) -> None:
    run = FakeRunner(fail="address")
    iface, wg = make(run, tmp_path)
    with pytest.raises(ToolError):
        iface.up(SERVER, KEY, wg, [])
    assert ["ip", "link", "del", "dev", "wg0"] not in run.argvs


def test_forward_and_firewall(tmp_path: Path) -> None:
    run = FakeRunner()
    iface, wg = make(run, tmp_path)
    iface.up(SERVER, KEY, wg, [], forward=True, firewall=FirewallPolicy(wan="ens5"))
    assert (tmp_path / "ip_forward").read_text() == "1\n"
    argv, script = run.calls[-1]
    assert argv == ["nft", "-f", "/dev/stdin"]
    assert script is not None
    assert script.startswith("table inet netguard_wg0\ndelete table inet netguard_wg0\n")
    assert 'ip saddr 10.8.0.0/24 oifname "ens5" masquerade' in script


def test_no_firewall_leaves_nftables_alone(tmp_path: Path) -> None:
    run = FakeRunner()
    iface, wg = make(run, tmp_path)
    iface.up(SERVER, KEY, wg, [])
    assert not any(argv[0] == "nft" for argv in run.argvs)


def test_failed_firewall_fails_up(tmp_path: Path) -> None:
    run = FakeRunner(fail="/dev/stdin")
    iface, wg = make(run, tmp_path)
    with pytest.raises(ToolError):
        iface.up(SERVER, KEY, wg, [], firewall=FirewallPolicy())


def test_forwarding_error_explains_docker(tmp_path: Path) -> None:
    run = FakeRunner()
    iface = ServerInterface("wg0", run=run, ip_forward_path=tmp_path / "missing" / "ip_forward")
    with pytest.raises(NetGuardError, match="--sysctl"):
        iface.up(SERVER, KEY, WireGuard("wg0", run=run), [], forward=True)


def test_down_removes_interface_and_firewall(tmp_path: Path) -> None:
    run = FakeRunner()
    iface, _ = make(run, tmp_path)
    assert iface.down() is True
    assert run.argvs == [
        ["ip", "link", "show", "dev", "wg0"],
        ["ip", "link", "del", "dev", "wg0"],
        ["nft", "-f", "/dev/stdin"],
    ]


def test_down_when_not_up(tmp_path: Path) -> None:
    run = FakeRunner(errors=MISSING)
    iface, _ = make(run, tmp_path)
    assert iface.down() is False
    assert ["ip", "link", "del", "dev", "wg0"] not in run.argvs


def test_exists_reraises_unexpected_errors(tmp_path: Path) -> None:
    run = FakeRunner(errors={("ip", "link", "show", "dev", "wg0"): "Permission denied"})
    iface, _ = make(run, tmp_path)
    with pytest.raises(ToolError):
        iface.exists()
