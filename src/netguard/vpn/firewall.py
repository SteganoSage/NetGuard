"""The server's nftables ruleset: what peers may reach, forwarding, NAT and MSS clamping.

One ``table inet netguard_<iface>`` holds everything, so it covers IPv4 and
IPv6 alike and comes off in one step. It is applied with the replace idiom
(declare, delete, declare again, in one ``nft -f`` transaction), so applying
twice is safe and there is never a moment without rules.

What it enforces:

* peers reach DNSentinel (and ping) on the server's tunnel address, nothing else
  on the server;
* peers reach each other only with ``allow_peer_to_peer``;
* peers reach the internet over IPv4 through ``wan``, masqueraded; IPv6 from
  peers is dropped (no IPv6 through the VPN, and no leak);
* tunnel addresses arriving on any other interface are dropped as spoofed;
* TCP MSS is clamped to the route MTU in both directions;
* with ``filter_input``, the server itself accepts only WireGuard, SSH, ICMP and
  DHCP from outside.
"""

import re
from dataclasses import dataclass

from jinja2 import Environment, PackageLoader, StrictUndefined

from netguard.errors import NetGuardError
from netguard.vpn.server import ServerConfig
from netguard.vpn.wg import IFACE_RE

_ENV = Environment(
    loader=PackageLoader("netguard.vpn", "templates"),
    autoescape=False,  # noqa: S701 - an nft script, not HTML; every value is validated
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)


class FirewallError(NetGuardError):
    pass


@dataclass(frozen=True, slots=True)
class FirewallPolicy:
    wan: str | None = None
    """Interface towards the internet. None: peers reach the server only."""
    allow_peer_to_peer: bool = False
    filter_input: bool = True
    """Drop everything to the server that is not WireGuard, SSH, ICMP or DHCP."""
    ssh_port: int | None = 22
    agent_port: int | None = None
    """The server agent's port on the tunnel address (Phase 3)."""

    def __post_init__(self) -> None:
        if self.wan is not None and not IFACE_RE.fullmatch(self.wan):
            raise FirewallError(f"invalid WAN interface name {self.wan!r}")
        for name, port in (("SSH", self.ssh_port), ("agent", self.agent_port)):
            if port is not None and not 1 <= port <= 65535:
                raise FirewallError(f"invalid {name} port {port}")


def _safe(iface: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", iface)


def table_name(iface: str) -> str:
    return "netguard_" + _safe(iface)


def legacy_nat_table(iface: str) -> str:
    """Phase 1's NAT-only table (``--masquerade``), removed whenever the ruleset changes."""
    return "netguard_nat_" + _safe(iface)


def _drop_tables(iface: str) -> str:
    # Declaring a table before deleting it makes the delete succeed whether or not it exists.
    return "".join(
        f"table {family} {name}\ndelete table {family} {name}\n"
        for family, name in (("inet", table_name(iface)), ("ip", legacy_nat_table(iface)))
    )


def render_ruleset(server: ServerConfig, iface: str, policy: FirewallPolicy) -> str:
    """The table definition alone (what a golden file or ``nft -c`` checks)."""
    if not IFACE_RE.fullmatch(iface):
        raise FirewallError(f"invalid interface name {iface!r}")
    if policy.wan == iface:
        raise FirewallError(f"the WAN interface cannot be the tunnel interface {iface!r}")
    return _ENV.get_template("server.nft.j2").render(
        table=table_name(iface),
        iface=iface,
        network=server.network,
        address=server.address,
        listen_port=server.listen_port,
        wan=policy.wan,
        allow_peer_to_peer=policy.allow_peer_to_peer,
        filter_input=policy.filter_input,
        ssh_port=policy.ssh_port,
        agent_port=policy.agent_port,
    )


def apply_script(server: ServerConfig, iface: str, policy: FirewallPolicy) -> str:
    """An ``nft -f`` script that replaces the ruleset atomically."""
    return _drop_tables(iface) + render_ruleset(server, iface, policy)


def removal_script(iface: str) -> str:
    return _drop_tables(iface)
