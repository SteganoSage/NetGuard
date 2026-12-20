"""Render WireGuard configs from templates, and QR codes for phones.

Every value that reaches a template has already been validated (keys, IPs,
the endpoint, peer names), so a value cannot add lines to a config.
"""

import io
from collections.abc import Iterable

import qrcode
from jinja2 import Environment, PackageLoader, StrictUndefined

from netguard.vpn.peers import Peer
from netguard.vpn.server import ServerConfig

_ENV = Environment(
    loader=PackageLoader("netguard.vpn", "templates"),
    autoescape=False,  # noqa: S701 - WireGuard config files, not HTML
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)


def render_server_config(server: ServerConfig, private_key: str, peers: Iterable[Peer]) -> str:
    """The server's ``wg0.conf`` in wg-quick format. Revoked peers are left out."""
    active = [p for p in peers if p.active]
    return _ENV.get_template("server.conf.j2").render(
        server=server, private_key=private_key, peers=active
    )


def render_client_config(server: ServerConfig, peer: Peer, client_private_key: str) -> str:
    """A client config for the WireGuard apps and wg-quick. It contains a private key."""
    return _ENV.get_template("client.conf.j2").render(
        server=server, peer=peer, client_private_key=client_private_key
    )


def qr_ascii(text: str) -> str:
    qr = qrcode.QRCode(border=1)
    qr.add_data(text)
    qr.make(fit=True)
    out = io.StringIO()
    qr.print_ascii(out=out, invert=True)
    return out.getvalue()


def qr_png(text: str) -> bytes:
    out = io.BytesIO()
    qrcode.make(text).save(out)
    return out.getvalue()
