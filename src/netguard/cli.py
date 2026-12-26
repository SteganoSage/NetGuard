"""The ``netguard`` command line."""

import asyncio
import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from ipaddress import IPv4Network
from pathlib import Path
from typing import Annotated

import typer

from netguard._fs import write_file_atomic
from netguard.dns.attribution import PeerQuery, tag
from netguard.dns.client import DEFAULT_SOCKET, EventSocket
from netguard.dns.config import DEFAULT_BLOCKLISTS, render_dnsentinel_config
from netguard.errors import NetGuardError
from netguard.events import Event, JsonlPublisher, Source
from netguard.settings import Settings
from netguard.vpn.directory import PeerDirectory
from netguard.vpn.firewall import FirewallPolicy, render_ruleset, table_name
from netguard.vpn.interface import ServerInterface
from netguard.vpn.monitor import HandshakeTracker
from netguard.vpn.peers import PeerStore
from netguard.vpn.render import qr_ascii, qr_png
from netguard.vpn.server import KEY_FILE, init_server, load_server
from netguard.vpn.service import PeerService
from netguard.vpn.wg import WgError, WireGuard

app = typer.Typer(no_args_is_help=True, help="NetGuard: a WireGuard VPN with MITM detection.")
server_app = typer.Typer(no_args_is_help=True, help="Set up and manage the VPN server.")
peer_app = typer.Typer(no_args_is_help=True, help="Add, list and revoke VPN peers (devices).")
dns_app = typer.Typer(no_args_is_help=True, help="DNSentinel, the VPN's resolver.")
app.add_typer(server_app, name="server")
app.add_typer(peer_app, name="peer")
app.add_typer(dns_app, name="dns")


@app.callback()
def main(
    ctx: typer.Context,
    state_dir: Annotated[
        Path | None,
        typer.Option(help="State directory. Default: $NETGUARD_STATE_DIR or /var/lib/netguard."),
    ] = None,
    no_apply: Annotated[
        bool,
        typer.Option(
            "--no-apply", help="Update the store and config files only; leave the live wg alone."
        ),
    ] = False,
) -> None:
    settings = Settings()
    updates: dict[str, object] = {}
    if state_dir is not None:
        updates["state_dir"] = state_dir
    if no_apply:
        updates["apply"] = False
    ctx.obj = settings.model_copy(update=updates)


@contextmanager
def _errors() -> Iterator[None]:
    """Show expected failures as one line, not a traceback."""
    try:
        yield
    except NetGuardError as e:
        typer.secho(f"error: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from e


@contextmanager
def _service(settings: Settings) -> Iterator[PeerService]:
    server, private = load_server(settings.state_dir)
    with PeerStore(settings.db_path) as store:
        yield PeerService(
            store=store,
            server=server,
            server_private_key=private,
            config_path=settings.server_conf,
            publish=JsonlPublisher(settings.events_log),
            wg=WireGuard(settings.interface) if settings.apply else None,
        )


# -- server -------------------------------------------------------------------


@server_app.command("init")
def server_init(
    ctx: typer.Context,
    endpoint: Annotated[
        str, typer.Option(help="Public host:port that clients connect to, e.g. 203.0.113.5:51820.")
    ],
    listen_port: Annotated[int, typer.Option(help="UDP port the server listens on.")] = 51820,
    network: Annotated[str, typer.Option(help="Tunnel network.")] = "10.8.0.0/24",
    dns: Annotated[
        list[str] | None,
        typer.Option(
            help="DNS server for clients (repeatable). Default: the server's tunnel address, "
            "where DNSentinel answers."
        ),
    ] = None,
    force: Annotated[
        bool, typer.Option(help="Replace an existing server key (breaks all client configs).")
    ] = False,
) -> None:
    """Create the server key pair and settings."""
    settings: Settings = ctx.obj
    with _errors():
        try:
            net = IPv4Network(network)
        except ValueError as e:
            raise NetGuardError(f"invalid network {network!r}: {e}") from e
        cfg = init_server(
            settings.state_dir,
            endpoint=endpoint,
            listen_port=listen_port,
            network=net,
            client_dns=dns,
            force=force,
        )
    typer.echo(f"Server initialised in {settings.state_dir}")
    typer.echo(f"  public key : {cfg.public_key}")
    typer.echo(
        f"  address    : {cfg.address}/{cfg.network.prefixlen}, listening on {cfg.listen_port}"
    )
    typer.echo(f"  endpoint   : {cfg.endpoint}")
    typer.echo("Next: netguard peer add <name>")


@server_app.command("show")
def server_show(ctx: typer.Context) -> None:
    """Print the server settings (never the private key)."""
    settings: Settings = ctx.obj
    with _errors():
        cfg, _ = load_server(settings.state_dir)
    typer.echo(cfg.model_dump_json(indent=2))


@server_app.command("render")
def server_render(ctx: typer.Context) -> None:
    """Write the server's wg-quick config from the peer store."""
    settings: Settings = ctx.obj
    with _errors(), _service(settings) as svc:
        path = svc.write_server_config()
    typer.echo(f"Wrote {path}")


@server_app.command("sync")
def server_sync(ctx: typer.Context) -> None:
    """Make the live interface match the peer store."""
    settings: Settings = ctx.obj
    with _errors(), _service(settings) as svc:
        result = svc.sync()
    typer.echo(f"added: {', '.join(result.added) or 'none'}")
    typer.echo(f"removed: {', '.join(result.removed) or 'none'}")


def _require_root(command: str) -> None:
    if os.geteuid() != 0:
        raise NetGuardError(
            f"`netguard {command}` changes network interfaces and needs root. "
            "Use sudo, and pass --state-dir because sudo drops NETGUARD_STATE_DIR: "
            f"sudo .venv/bin/netguard --state-dir DIR {command}"
        )


WanOption = Annotated[
    str | None,
    typer.Option(
        metavar="IFACE",
        help="Interface towards the internet: peers' IPv4 traffic is forwarded and "
        "masqueraded out of it. Without it, peers reach the server only.",
    ),
]
PeerToPeerOption = Annotated[
    bool, typer.Option("--allow-peer-to-peer", help="Let peers reach each other's tunnel IPs.")
]
SshPortOption = Annotated[int, typer.Option(help="SSH port to keep open on the server (0: none).")]
FilterInputOption = Annotated[
    bool,
    typer.Option(
        help="Drop traffic to the server except WireGuard, SSH, ICMP and DHCP. "
        "Turn off on a host that serves other things."
    ),
]


def _policy(wan: str | None, p2p: bool, ssh_port: int, filter_input: bool) -> FirewallPolicy:
    return FirewallPolicy(
        wan=wan,
        allow_peer_to_peer=p2p,
        filter_input=filter_input,
        ssh_port=ssh_port or None,
    )


@server_app.command("firewall")
def server_firewall(
    ctx: typer.Context,
    wan: WanOption = None,
    allow_peer_to_peer: PeerToPeerOption = False,
    ssh_port: SshPortOption = 22,
    filter_input: FilterInputOption = True,
) -> None:
    """Print the nftables ruleset `server up` would apply, without applying it."""
    settings: Settings = ctx.obj
    with _errors():
        server, _ = load_server(settings.state_dir)
        text = render_ruleset(
            server, settings.interface, _policy(wan, allow_peer_to_peer, ssh_port, filter_input)
        )
    typer.echo(text, nl=False)


@server_app.command("up")
def server_up(
    ctx: typer.Context,
    forward: Annotated[
        bool, typer.Option(help="Turn on IPv4 forwarding so peers can reach the internet.")
    ] = False,
    wan: WanOption = None,
    allow_peer_to_peer: PeerToPeerOption = False,
    ssh_port: SshPortOption = 22,
    filter_input: FilterInputOption = True,
    firewall: Annotated[
        bool,
        typer.Option(help="Apply NetGuard's nftables ruleset. Off: leave nftables alone."),
    ] = True,
    masquerade: Annotated[
        str | None, typer.Option(hidden=True, help="Old name for --wan (Phase 1).")
    ] = None,
) -> None:
    """Create and configure the WireGuard interface, load every active peer, apply the firewall."""
    settings: Settings = ctx.obj
    with _errors():
        if not settings.apply:
            raise NetGuardError("server up changes the live interface; it cannot use --no-apply")
        if masquerade is not None:
            if wan is not None and wan != masquerade:
                raise NetGuardError("--masquerade is the old name for --wan: give only one")
            typer.echo("Note: --masquerade is now --wan.", err=True)
            wan = masquerade
        if wan is not None and not firewall:
            raise NetGuardError("--wan needs the firewall: the NAT rule is part of the ruleset")
        policy = _policy(wan, allow_peer_to_peer, ssh_port, filter_input) if firewall else None
        _require_root("server up")
        server, _ = load_server(settings.state_dir)
        iface = ServerInterface(settings.interface)
        with _service(settings) as svc:
            active = svc.peers(include_revoked=False)
            iface.up(
                server,
                settings.state_dir / KEY_FILE,
                WireGuard(settings.interface),
                active,
                forward=forward,
                firewall=policy,
            )
            svc.write_server_config()
        JsonlPublisher(settings.events_log)(
            Event(
                source=Source.VPN,
                kind="server_up",
                subject=settings.interface,
                detail={
                    "address": f"{server.address}/{server.network.prefixlen}",
                    "listen_port": server.listen_port,
                    "peers": len(active),
                    "forward": forward,
                    "firewall": policy is not None,
                    "wan": wan,
                    "peer_to_peer": allow_peer_to_peer,
                },
            )
        )
    typer.echo(
        f"{settings.interface} is up: {server.address}/{server.network.prefixlen}, "
        f"UDP {server.listen_port}, {len(active)} peer(s) loaded"
    )
    if policy is not None:
        typer.echo(
            f"firewall: table inet {table_name(settings.interface)}, "
            f"peers {'may' if allow_peer_to_peer else 'may not'} reach each other, "
            f"NAT {'out of ' + wan if wan else 'off'}"
        )
    if wan is None:
        typer.echo("Note: no --wan, so peers reach the server but not the internet.", err=True)


@server_app.command("down")
def server_down(ctx: typer.Context) -> None:
    """Remove the WireGuard interface and NetGuard's firewall table."""
    settings: Settings = ctx.obj
    with _errors():
        _require_root("server down")
        existed = ServerInterface(settings.interface).down()
        JsonlPublisher(settings.events_log)(
            Event(source=Source.VPN, kind="server_down", subject=settings.interface)
        )
    typer.echo(f"{settings.interface} removed" if existed else f"{settings.interface} was not up")


@server_app.command("monitor")
def server_monitor(
    ctx: typer.Context,
    interval: Annotated[float, typer.Option(help="Seconds between polls.")] = 10.0,
    once: Annotated[bool, typer.Option(help="Poll once and exit.")] = False,
) -> None:
    """Publish handshake up and down events for each peer."""
    settings: Settings = ctx.obj
    wg = WireGuard(settings.interface)
    publish = JsonlPublisher(settings.events_log)
    with _errors(), PeerStore(settings.db_path) as store:

        def name_for(pub: str) -> str | None:
            peer = store.by_public_key(pub)
            return peer.name if peer else None

        tracker = HandshakeTracker(name_for)
        try:
            while True:
                for event in tracker.update(wg.latest_handshakes(), time.time()):
                    publish(event)
                    typer.echo(f"{event.ts:%H:%M:%S} {event.subject} {event.detail['state']}")
                if once:
                    break
                time.sleep(interval)
        except KeyboardInterrupt:
            pass


# -- peer ---------------------------------------------------------------------


@peer_app.command("add")
def peer_add(
    ctx: typer.Context,
    name: Annotated[str, typer.Argument(help="Device name, e.g. phone or laptop.")],
    psk: Annotated[bool, typer.Option(help="Add a pre-shared key (post-quantum hedge).")] = True,
    qr: Annotated[bool, typer.Option(help="Print a QR code for the mobile app.")] = True,
    out: Annotated[
        Path | None, typer.Option(help="Write the client config to this file (mode 0600).")
    ] = None,
    png: Annotated[
        Path | None, typer.Option(help="Write the QR code as a PNG (mode 0600).")
    ] = None,
) -> None:
    """Create a peer and print its client config once."""
    settings: Settings = ctx.obj
    with _errors(), _service(settings) as svc:
        issued = svc.add(name, psk=psk)
    peer, config = issued.peer, issued.client_config

    typer.secho(f"Added {peer.name} as {peer.tunnel_ip}", fg=typer.colors.GREEN, err=True)
    if out is not None:
        write_file_atomic(out, config, mode=0o600)
        typer.echo(f"Client config written to {out}", err=True)
    else:
        typer.echo(config)
    if png is not None:
        write_file_atomic(png, qr_png(config), mode=0o600)
        typer.echo(f"QR code written to {png}", err=True)
    if qr:
        typer.echo(qr_ascii(config))
    typer.secho(
        "This is the only time the client private key is shown. NetGuard does not store it.",
        fg=typer.colors.YELLOW,
        err=True,
    )
    if not settings.apply:
        typer.echo("Not applied to the live interface (--no-apply).", err=True)


@peer_app.command("list")
def peer_list(
    ctx: typer.Context,
    all_: Annotated[bool, typer.Option("--all", help="Include revoked peers.")] = False,
) -> None:
    """List peers with their tunnel address and last handshake."""
    settings: Settings = ctx.obj
    with _errors(), _service(settings) as svc:
        peers = svc.peers(include_revoked=all_)
    handshakes: dict[str, int] = {}
    if settings.apply:
        try:
            handshakes = WireGuard(settings.interface).latest_handshakes()
        except WgError:
            pass  # interface down or wg missing: show the store only
    now = time.time()
    rows = [("NAME", "TUNNEL IP", "STATUS", "CREATED", "LAST HANDSHAKE")]
    for p in peers:
        last = handshakes.get(p.public_key, 0)
        rows.append(
            (
                p.name,
                str(p.tunnel_ip),
                "active" if p.active else "revoked",
                f"{p.created_at:%Y-%m-%d %H:%M}",
                f"{int(now - last)}s ago" if last else "-",
            )
        )
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    for r in rows:
        typer.echo("  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)).rstrip())


@peer_app.command("revoke")
def peer_revoke(
    ctx: typer.Context,
    name: Annotated[str, typer.Argument(help="Peer to revoke.")],
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")] = False,
) -> None:
    """Cut a peer off immediately. Its tunnel address is never reused."""
    settings: Settings = ctx.obj
    if not yes:
        typer.confirm(f"Revoke {name}? Its device loses access immediately.", abort=True)
    with _errors(), _service(settings) as svc:
        peer = svc.revoke(name)
    typer.echo(f"Revoked {peer.name} ({peer.tunnel_ip})")


# -- dns ----------------------------------------------------------------------

SocketOption = Annotated[Path, typer.Option("--socket", help="DNSentinel's event socket.")]


@dns_app.command("config")
def dns_config(
    ctx: typer.Context,
    out: Annotated[
        Path | None, typer.Option(help="Write the config here instead of printing it.")
    ] = None,
    events_socket: Annotated[
        str, typer.Option(help="Where DNSentinel creates its event socket.")
    ] = str(DEFAULT_SOCKET),
    blocklist: Annotated[
        list[str] | None,
        typer.Option(help="Blocklist path, relative to DNSentinel's directory (repeatable)."),
    ] = None,
    dga_allowlist: Annotated[
        str | None, typer.Option(help="Domains the DGA model must never flag.")
    ] = None,
) -> None:
    """Render DNSentinel's config: listen on the tunnel address, serve VPN peers only."""
    settings: Settings = ctx.obj
    with _errors():
        server, _ = load_server(settings.state_dir)
        text = render_dnsentinel_config(
            server,
            events_socket=events_socket,
            blocklists=blocklist or DEFAULT_BLOCKLISTS,
            dga_allowlist=dga_allowlist,
        )
    if out is None:
        typer.echo(text, nl=False)
        return
    # 0644: DNSentinel may run as another user, and the file holds nothing secret.
    write_file_atomic(out, text, mode=0o644)
    typer.echo(f"Wrote {out} (DNSentinel on {server.address}:53 for {server.network})", err=True)


@dns_app.command("ping")
def dns_ping(socket: SocketOption = DEFAULT_SOCKET) -> None:
    """Check that DNSentinel answers commands on its event socket."""

    async def ping() -> float:
        async with EventSocket(socket) as es:
            start = time.monotonic()
            await es.ping()
            return time.monotonic() - start

    with _errors():
        took = asyncio.run(ping())
    typer.echo(f"DNSentinel answered on {socket} in {took * 1000:.1f} ms")


def _format_query(pq: PeerQuery) -> str:
    q = pq.query
    parts = [
        f"{q.ts.astimezone():%H:%M:%S}",
        pq.label,
        q.qtype,
        q.qname,
        q.rcode,
        f"{q.latency_us / 1000:.0f}ms",
    ]
    if q.dga is not None:
        parts.append(f"dga={q.dga:.2f}")
    if q.blocked:
        parts.append(f"BLOCKED ({q.action}{': ' + q.rule if q.rule else ''})")
    return "  ".join(parts)


@dns_app.command("watch")
def dns_watch(
    ctx: typer.Context,
    socket: SocketOption = DEFAULT_SOCKET,
    count: Annotated[int, typer.Option(help="Stop after this many queries (0: never).")] = 0,
    json_: Annotated[bool, typer.Option("--json", help="Print DNSentinel's JSON lines.")] = False,
) -> None:
    """Print each query DNSentinel answers, with the peer that sent it."""
    settings: Settings = ctx.obj

    async def watch(directory: PeerDirectory | None) -> int:
        seen = 0
        async with EventSocket(socket) as es:
            async for query in es.events():
                if json_:
                    typer.echo(query.model_dump_json(exclude_none=True))
                else:
                    typer.echo(_format_query(tag(query, directory)))
                seen += 1
                if count and seen >= count:
                    break
            if es.dropped_upstream or es.dropped_locally:
                typer.echo(
                    f"dropped: {es.dropped_upstream} by DNSentinel, "
                    f"{es.dropped_locally} here (reader too slow)",
                    err=True,
                )
        return seen

    with _errors():
        # Without a peer store (e.g. watching the dev resolver) queries show raw addresses.
        if not settings.db_path.exists():
            store = None
        else:
            store = PeerStore(settings.db_path)
        try:
            asyncio.run(watch(PeerDirectory(store) if store else None))
        except KeyboardInterrupt:
            pass
        finally:
            if store is not None:
                store.close()
