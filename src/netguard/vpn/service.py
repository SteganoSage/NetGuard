"""The peer lifecycle: store, live interface, rendered config and events in one place.

The CLI (and later the API) only calls this class, so the order of steps and the
rollback rules live here and are tested here.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from netguard._fs import write_file_atomic
from netguard.errors import NetGuardError
from netguard.events import Event, Publisher, Severity, Source
from netguard.vpn.keys import generate_preshared_key, generate_private_key, public_key
from netguard.vpn.peers import Peer, PeerStore
from netguard.vpn.render import render_client_config, render_server_config
from netguard.vpn.server import ServerConfig
from netguard.vpn.wg import SyncResult, WgError, WireGuard

Clock = Callable[[], datetime]


def _utcnow() -> datetime:
    return datetime.now(UTC)


class RevokeNotApplied(NetGuardError):
    pass


@dataclass(frozen=True)
class IssuedPeer:
    peer: Peer
    client_config: str
    """Contains the client's private key. Show it once and never store it."""


class PeerService:
    def __init__(
        self,
        *,
        store: PeerStore,
        server: ServerConfig,
        server_private_key: str,
        config_path: Path,
        publish: Publisher,
        wg: WireGuard | None = None,
        clock: Clock = _utcnow,
    ) -> None:
        self._store = store
        self._server = server
        self._server_private_key = server_private_key
        self._config_path = config_path
        self._publish = publish
        self._wg = wg  # None: update the store and files only (--no-apply)
        self._clock = clock

    def add(self, name: str, *, psk: bool = True) -> IssuedPeer:
        client_private = generate_private_key()
        peer = self._store.add(
            name,
            public_key(client_private),
            self._server.network,
            psk=generate_preshared_key() if psk else None,
            now=self._clock(),
        )
        if self._wg is not None:
            try:
                self._wg.add_peer(peer.public_key, peer.tunnel_ip, peer.psk)
            except WgError:
                self._store.delete_unissued(peer.name)  # the config was never shown
                raise
        self.write_server_config()
        self._publish(
            Event(
                source=Source.VPN,
                kind="peer_added",
                subject=peer.name,
                detail={
                    "tunnel_ip": str(peer.tunnel_ip),
                    "public_key": peer.public_key,
                    "psk": peer.psk is not None,
                    "live": self._wg is not None,
                },
            )
        )
        return IssuedPeer(peer, render_client_config(self._server, peer, client_private))

    def revoke(self, name: str) -> Peer:
        # The store goes first: even if the live change fails, the next sync removes the peer.
        peer = self._store.revoke(name, now=self._clock())
        live_error: WgError | None = None
        if self._wg is not None:
            try:
                self._wg.remove_peer(peer.public_key)
            except WgError as e:
                live_error = e
        self.write_server_config()
        self._publish(
            Event(
                source=Source.VPN,
                kind="peer_revoked",
                severity=Severity.LOW,
                subject=peer.name,
                detail={
                    "tunnel_ip": str(peer.tunnel_ip),
                    "public_key": peer.public_key,
                    "live_removed": self._wg is not None and live_error is None,
                },
            )
        )
        if live_error is not None:
            raise RevokeNotApplied(
                f"{name} is revoked in the store and the config file, but removing it from "
                f"the live interface failed ({live_error}). Run `netguard server sync`."
            ) from live_error
        return peer

    def sync(self) -> SyncResult:
        if self._wg is None:
            raise NetGuardError("sync needs the live interface; it cannot run with --no-apply")
        result = self._wg.sync(self._store.active())
        self.write_server_config()
        return result

    def peers(self, *, include_revoked: bool = True) -> list[Peer]:
        return self._store.list_peers(include_revoked=include_revoked)

    def write_server_config(self) -> Path:
        text = render_server_config(self._server, self._server_private_key, self._store.active())
        write_file_atomic(self._config_path, text, mode=0o600)
        return self._config_path
