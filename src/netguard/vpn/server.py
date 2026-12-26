"""The server's identity: its key pair and the settings every client config needs.

``netguard server init`` writes two files to the state directory:

* ``server.key``: the private key, mode 0600.
* ``server.json``: the public settings (endpoint, port, network, DNS, public key).
"""

from ipaddress import IPv4Address, IPv4Network, ip_address
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator

from netguard._fs import write_file_atomic
from netguard.errors import NetGuardError
from netguard.vpn.keys import generate_private_key, is_valid_key, public_key
from netguard.vpn.peers import server_address

KEY_FILE = "server.key"
CONFIG_FILE = "server.json"
DEFAULT_NETWORK = IPv4Network("10.8.0.0/24")


class ServerError(NetGuardError):
    pass


class ServerNotInitialised(ServerError):
    pass


class ServerAlreadyInitialised(ServerError):
    pass


class ServerConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    endpoint: str
    public_key: str
    listen_port: int = Field(default=51820, ge=1, le=65535)
    network: IPv4Network = DEFAULT_NETWORK
    client_dns: list[str] = Field(default_factory=list)
    """DNS servers for clients. Empty: the server's own tunnel address, where DNSentinel runs."""
    mtu: int = Field(default=1420, ge=1280, le=1500)

    @field_validator("endpoint")
    @classmethod
    def _check_endpoint(cls, v: str) -> str:
        host, sep, port = v.rpartition(":")
        bad = (
            not sep
            or not host
            or not port.isdigit()
            or not 1 <= int(port) <= 65535
            or any(c.isspace() for c in v)
            or (":" in host and not (host.startswith("[") and host.endswith("]")))
        )
        if bad:
            raise ValueError(
                "endpoint must be host:port, for example vpn.example.com:51820 "
                "or [2001:db8::1]:51820"
            )
        return v

    @field_validator("public_key")
    @classmethod
    def _check_key(cls, v: str) -> str:
        if not is_valid_key(v):
            raise ValueError("not a valid WireGuard public key")
        return v

    @field_validator("network")
    @classmethod
    def _check_network(cls, v: IPv4Network) -> IPv4Network:
        if v.prefixlen > 30:
            raise ValueError("the tunnel network needs room for a server and a peer: /30 or larger")
        return v

    @field_validator("client_dns")
    @classmethod
    def _check_dns(cls, v: list[str]) -> list[str]:
        for server in v:
            ip_address(server)  # raises ValueError for anything that is not an IP
        return v

    @property
    def address(self) -> IPv4Address:
        return server_address(self.network)

    @property
    def dns_servers(self) -> list[str]:
        return self.client_dns or [str(self.address)]


def init_server(
    state_dir: Path,
    *,
    endpoint: str,
    listen_port: int = 51820,
    network: IPv4Network = DEFAULT_NETWORK,
    client_dns: list[str] | None = None,
    force: bool = False,
) -> ServerConfig:
    key_path, cfg_path = state_dir / KEY_FILE, state_dir / CONFIG_FILE
    if (key_path.exists() or cfg_path.exists()) and not force:
        raise ServerAlreadyInitialised(
            f"a server is already set up in {state_dir}. Re-initialising creates a new "
            "server key, and every existing client config stops working; pass --force "
            "if that is what you want."
        )
    private = generate_private_key()
    try:
        cfg = ServerConfig(
            endpoint=endpoint,
            public_key=public_key(private),
            listen_port=listen_port,
            network=network,
            client_dns=client_dns or [],
        )
    except ValueError as e:
        raise ServerError(str(e)) from e
    write_file_atomic(key_path, private + "\n", mode=0o600)
    write_file_atomic(cfg_path, cfg.model_dump_json(indent=2) + "\n", mode=0o644)
    return cfg


def load_server(state_dir: Path) -> tuple[ServerConfig, str]:
    """Return the server settings and its private key."""
    key_path, cfg_path = state_dir / KEY_FILE, state_dir / CONFIG_FILE
    if not key_path.exists() or not cfg_path.exists():
        raise ServerNotInitialised(
            f"no server set up in {state_dir}: run `netguard server init --endpoint HOST:PORT`"
        )
    cfg = ServerConfig.model_validate_json(cfg_path.read_text())
    private = key_path.read_text().strip()
    if public_key(private) != cfg.public_key:
        raise ServerError(f"{key_path} does not match the public key in {cfg_path}")
    return cfg, private
