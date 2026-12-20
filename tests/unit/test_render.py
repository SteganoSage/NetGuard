import configparser
from collections.abc import Callable
from datetime import UTC, datetime
from ipaddress import IPv4Address

from netguard.vpn.peers import Peer
from netguard.vpn.render import qr_ascii, qr_png, render_client_config, render_server_config
from netguard.vpn.server import ServerConfig
from tests.conftest import fixed_key

SERVER = ServerConfig(endpoint="vpn.example.com:51820", public_key=fixed_key(1))
T0 = datetime(2026, 12, 19, tzinfo=UTC)


def make_peer(id_: int, name: str, last_octet: int, psk: str | None, revoked: bool = False) -> Peer:
    return Peer(
        id=id_,
        name=name,
        public_key=fixed_key(10 + id_),
        tunnel_ip=IPv4Address(f"10.8.0.{last_octet}"),
        psk=psk,
        created_at=T0,
        revoked_at=T0 if revoked else None,
    )


PEERS = [
    make_peer(1, "phone", 2, fixed_key(99)),
    make_peer(2, "laptop", 3, None),
    make_peer(3, "old-tablet", 4, None, revoked=True),
]


def test_server_config_golden(golden: Callable[[str, str], None]) -> None:
    text = render_server_config(SERVER, fixed_key(2), PEERS)
    golden("server.conf", text)
    assert "old-tablet" not in text
    assert text.count("[Peer]") == 2


def test_server_config_with_no_peers(golden: Callable[[str, str], None]) -> None:
    golden("server-empty.conf", render_server_config(SERVER, fixed_key(2), []))


def test_client_config_golden(golden: Callable[[str, str], None]) -> None:
    golden("client-phone.conf", render_client_config(SERVER, PEERS[0], fixed_key(3)))


def test_client_config_parses_back() -> None:
    parser = configparser.ConfigParser()
    parser.optionxform = str  # type: ignore[assignment, method-assign]  # keep key case
    parser.read_string(render_client_config(SERVER, PEERS[0], fixed_key(3)))
    assert parser["Interface"]["Address"] == "10.8.0.2/32"
    assert parser["Interface"]["PrivateKey"] == fixed_key(3)
    assert parser["Peer"]["PublicKey"] == SERVER.public_key
    assert parser["Peer"]["PresharedKey"] == fixed_key(99)
    assert parser["Peer"]["AllowedIPs"] == "0.0.0.0/0, ::/0"


def test_client_without_psk_has_no_psk_line() -> None:
    assert "PresharedKey" not in render_client_config(SERVER, PEERS[1], fixed_key(3))


def test_qr_outputs() -> None:
    config = render_client_config(SERVER, PEERS[0], fixed_key(3))
    assert qr_png(config).startswith(b"\x89PNG\r\n\x1a\n")
    assert len(qr_ascii(config).splitlines()) > 20
