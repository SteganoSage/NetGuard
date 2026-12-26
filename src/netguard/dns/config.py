"""Render DNSentinel's configuration for the VPN from NetGuard's server settings."""

import re
from collections.abc import Sequence
from pathlib import PurePosixPath

from jinja2 import Environment, PackageLoader, StrictUndefined

from netguard.dns.client import DEFAULT_SOCKET
from netguard.errors import NetGuardError
from netguard.vpn.server import ServerConfig

DEFAULT_BLOCKLISTS = ("config/lists/custom_block.txt",)
_SAFE_PATH = re.compile(r"^[A-Za-z0-9_./-]+$")  # nothing that could break out of a YAML scalar

_ENV = Environment(
    loader=PackageLoader("netguard.dns", "templates"),
    autoescape=False,  # noqa: S701 - YAML, not HTML; every value is validated first
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)


def _check_path(value: str, what: str) -> str:
    if not _SAFE_PATH.fullmatch(value):
        raise NetGuardError(f"{what} {value!r} may only use letters, digits and . _ / -")
    return value


def render_dnsentinel_config(
    server: ServerConfig,
    *,
    events_socket: str = str(DEFAULT_SOCKET),
    blocklists: Sequence[str] = DEFAULT_BLOCKLISTS,
    dga_allowlist: str | None = None,
    cache_mb: int = 128,
) -> str:
    if not PurePosixPath(events_socket).is_absolute():
        raise NetGuardError("the event socket path must be absolute")
    return _ENV.get_template("dnsentinel.yaml.j2").render(
        server=server,
        events_socket=_check_path(events_socket, "event socket"),
        blocklists=[_check_path(p, "blocklist") for p in blocklists],
        dga_allowlist=_check_path(dga_allowlist, "DGA allowlist") if dga_allowlist else None,
        cache_mb=int(cache_mb),
    )
