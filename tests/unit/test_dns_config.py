from collections.abc import Callable
from ipaddress import IPv4Network

import pytest

from netguard.dns.config import render_dnsentinel_config
from netguard.errors import NetGuardError
from netguard.vpn.server import ServerConfig
from tests.conftest import fixed_key

SERVER = ServerConfig(endpoint="vpn.example.com:51820", public_key=fixed_key(1))


def test_golden(golden: Callable[[str, str], None]) -> None:
    golden("dnsentinel.yaml", render_dnsentinel_config(SERVER))


def test_serves_the_tunnel_only() -> None:
    text = render_dnsentinel_config(
        SERVER.model_copy(update={"network": IPv4Network("10.9.0.0/24")})
    )
    assert 'udp: "10.9.0.1:53"' in text and 'tcp: "10.9.0.1:53"' in text
    assert '- "10.9.0.0/24"' in text
    assert "0.0.0.0" not in text  # noqa: S104 - checking it is absent
    assert 'addr: "127.0.0.1:9153"' in text


def test_options() -> None:
    text = render_dnsentinel_config(
        SERVER,
        events_socket="/run/ng/dns.sock",
        blocklists=["config/lists/a.txt", "config/lists/b.txt"],
        dga_allowlist="config/lists/dga_allow.txt",
        cache_mb=64,
    )
    assert "socket: /run/ng/dns.sock" in text
    assert "- config/lists/a.txt\n    - config/lists/b.txt" in text
    assert "allowlist: config/lists/dga_allow.txt" in text
    assert "max_memory_mb: 64" in text


def test_no_dga_allowlist_line_by_default() -> None:
    assert "dga_allow" not in render_dnsentinel_config(SERVER)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"events_socket": "relative/events.sock"},
        {"events_socket": "/run/x.sock\n  evil: true"},
        {"blocklists": ["lists/a.txt # comment"]},
        {"blocklists": ['x"; y']},
        {"dga_allowlist": "a b"},
    ],
)
def test_unsafe_values_are_refused(kwargs: dict[str, object]) -> None:
    with pytest.raises(NetGuardError):
        render_dnsentinel_config(SERVER, **kwargs)  # type: ignore[arg-type]
