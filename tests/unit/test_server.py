from ipaddress import IPv4Network
from pathlib import Path

import pytest
from pydantic import ValidationError

from netguard.vpn.keys import public_key
from netguard.vpn.server import (
    ServerAlreadyInitialised,
    ServerConfig,
    ServerError,
    ServerNotInitialised,
    init_server,
    load_server,
)
from tests.conftest import fixed_key


def test_init_writes_private_key_and_public_settings(tmp_path: Path) -> None:
    cfg = init_server(tmp_path, endpoint="vpn.example.com:51820")
    assert (tmp_path / "server.key").stat().st_mode & 0o777 == 0o600
    loaded, private = load_server(tmp_path)
    assert loaded == cfg
    assert public_key(private) == cfg.public_key
    assert private not in (tmp_path / "server.json").read_text()
    assert str(cfg.address) == "10.8.0.1"


def test_refuses_to_reinitialise_without_force(tmp_path: Path) -> None:
    first = init_server(tmp_path, endpoint="vpn.example.com:51820")
    with pytest.raises(ServerAlreadyInitialised):
        init_server(tmp_path, endpoint="vpn.example.com:51820")
    second = init_server(tmp_path, endpoint="vpn.example.com:51820", force=True)
    assert second.public_key != first.public_key


def test_load_before_init(tmp_path: Path) -> None:
    with pytest.raises(ServerNotInitialised):
        load_server(tmp_path)


def test_detects_mismatched_key(tmp_path: Path) -> None:
    init_server(tmp_path, endpoint="vpn.example.com:51820")
    (tmp_path / "server.key").write_text(fixed_key(7))
    with pytest.raises(ServerError):
        load_server(tmp_path)


@pytest.mark.parametrize(
    "endpoint",
    ["vpn.example.com:51820", "203.0.113.5:51820", "[2001:db8::1]:51820"],
)
def test_valid_endpoints(endpoint: str) -> None:
    assert ServerConfig(endpoint=endpoint, public_key=fixed_key(1)).endpoint == endpoint


@pytest.mark.parametrize(
    "endpoint",
    [
        "vpn.example.com",
        ":51820",
        "host:0",
        "host:70000",
        "host:port",
        "2001:db8::1:51820",
        "a b:51820",
        "host:51820\nPostUp = rm -rf /",
    ],
)
def test_invalid_endpoints(endpoint: str) -> None:
    with pytest.raises(ValidationError):
        ServerConfig(endpoint=endpoint, public_key=fixed_key(1))


def test_rejects_tiny_network_and_bad_dns() -> None:
    with pytest.raises(ValidationError):
        ServerConfig(endpoint="h:1", public_key=fixed_key(1), network=IPv4Network("10.8.0.0/31"))
    with pytest.raises(ValidationError):
        ServerConfig(endpoint="h:1", public_key=fixed_key(1), client_dns=["dns.google"])


def test_init_reports_bad_input_as_server_error(tmp_path: Path) -> None:
    with pytest.raises(ServerError):
        init_server(tmp_path, endpoint="no-port")
    assert not (tmp_path / "server.key").exists()
