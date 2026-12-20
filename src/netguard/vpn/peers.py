"""The peer store (SQLite) and the tunnel address allocator.

The store is the source of truth: the live ``wg0`` and the rendered ``wg0.conf``
are both derived from it.

Two rules hold here:

* A tunnel address is never reused, even after its peer is revoked, because
  old DNS events and alerts name devices by tunnel IP.
* The client's private key is never stored, only its public key. The pre-shared
  key is stored, because the server needs it too.
"""

import os
import re
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from types import TracebackType
from typing import Self

from netguard.errors import NetGuardError

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS peers (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    public_key  TEXT NOT NULL UNIQUE,
    tunnel_ip   TEXT NOT NULL UNIQUE,
    psk         TEXT,
    created_at  TEXT NOT NULL,
    revoked_at  TEXT
);
"""


class PeerError(NetGuardError):
    pass


class InvalidPeerName(PeerError):
    pass


class PeerExists(PeerError):
    pass


class PeerNotFound(PeerError):
    pass


class PeerAlreadyRevoked(PeerError):
    pass


class PoolExhausted(PeerError):
    pass


@dataclass(frozen=True, slots=True)
class Peer:
    id: int
    name: str
    public_key: str
    tunnel_ip: IPv4Address
    psk: str | None
    created_at: datetime
    revoked_at: datetime | None = None

    @property
    def active(self) -> bool:
        return self.revoked_at is None


def validate_name(name: str) -> str:
    if not NAME_RE.fullmatch(name):
        raise InvalidPeerName(
            f"invalid peer name {name!r}: use 1-32 characters of a-z, 0-9, '-' and '_', "
            "starting with a letter or digit"
        )
    return name


def server_address(network: IPv4Network) -> IPv4Address:
    """The server always takes the first host address, for example 10.8.0.1."""
    return network.network_address + 1


def allocate(network: IPv4Network, taken: set[IPv4Address]) -> IPv4Address:
    """Return the lowest free host address, skipping the server's."""
    reserved = server_address(network)
    for ip in network.hosts():
        if ip != reserved and ip not in taken:
            return ip
    raise PoolExhausted(f"no free tunnel address left in {network}")


def _row_to_peer(row: sqlite3.Row) -> Peer:
    return Peer(
        id=row["id"],
        name=row["name"],
        public_key=row["public_key"],
        tunnel_ip=IPv4Address(row["tunnel_ip"]),
        psk=row["psk"],
        created_at=datetime.fromisoformat(row["created_at"]),
        revoked_at=datetime.fromisoformat(row["revoked_at"]) if row["revoked_at"] else None,
    )


class PeerStore:
    def __init__(self, path: Path | str) -> None:
        if str(path) != ":memory:":
            _create_private_file(Path(path))
        # Autocommit mode: transactions are opened explicitly with BEGIN IMMEDIATE,
        # so two `peer add` commands can never allocate the same address.
        self._db = sqlite3.connect(str(path), isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.executescript(_SCHEMA)

    # -- lifecycle --------------------------------------------------------

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield self._db
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    # -- writes -----------------------------------------------------------

    def add(
        self,
        name: str,
        public_key: str,
        network: IPv4Network,
        *,
        psk: str | None = None,
        now: datetime | None = None,
    ) -> Peer:
        validate_name(name)
        created = now or datetime.now(UTC)
        with self._write() as db:
            taken = {IPv4Address(r[0]) for r in db.execute("SELECT tunnel_ip FROM peers")}
            ip = allocate(network, taken)
            try:
                cur = db.execute(
                    "INSERT INTO peers (name, public_key, tunnel_ip, psk, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (name, public_key, str(ip), psk, created.isoformat()),
                )
            except sqlite3.IntegrityError as e:
                raise PeerExists(
                    f"a peer named {name!r} or with that public key already exists"
                ) from e
            peer_id = cur.lastrowid
        peer = self._one("SELECT * FROM peers WHERE id = ?", (peer_id,))
        if peer is None:  # cannot happen: we just inserted it in this connection
            raise PeerNotFound(f"peer {name!r} vanished right after it was added")
        return peer

    def revoke(self, name: str, *, now: datetime | None = None) -> Peer:
        revoked = now or datetime.now(UTC)
        with self._write() as db:
            row = db.execute("SELECT revoked_at FROM peers WHERE name = ?", (name,)).fetchone()
            if row is None:
                raise PeerNotFound(f"no peer named {name!r}")
            if row["revoked_at"] is not None:
                raise PeerAlreadyRevoked(f"peer {name!r} is already revoked")
            db.execute(
                "UPDATE peers SET revoked_at = ? WHERE name = ?", (revoked.isoformat(), name)
            )
        return self.require(name)

    def delete_unissued(self, name: str) -> None:
        """Remove a peer whose config was never handed out.

        Only for rolling back a failed ``add``. Since nobody ever received the
        config, freeing its address does not break the never-reuse rule.
        """
        with self._write() as db:
            db.execute("DELETE FROM peers WHERE name = ?", (name,))

    # -- reads ------------------------------------------------------------

    def _one(self, sql: str, params: tuple[object, ...]) -> Peer | None:
        row = self._db.execute(sql, params).fetchone()
        return _row_to_peer(row) if row else None

    def get(self, name: str) -> Peer | None:
        return self._one("SELECT * FROM peers WHERE name = ?", (name,))

    def require(self, name: str) -> Peer:
        peer = self.get(name)
        if peer is None:
            raise PeerNotFound(f"no peer named {name!r}")
        return peer

    def by_ip(self, ip: IPv4Address | str) -> Peer | None:
        return self._one("SELECT * FROM peers WHERE tunnel_ip = ?", (str(ip),))

    def by_public_key(self, public_key: str) -> Peer | None:
        return self._one("SELECT * FROM peers WHERE public_key = ?", (public_key,))

    def list_peers(self, *, include_revoked: bool = True) -> list[Peer]:
        sql = "SELECT * FROM peers"
        if not include_revoked:
            sql += " WHERE revoked_at IS NULL"
        return [_row_to_peer(r) for r in self._db.execute(sql + " ORDER BY id")]

    def active(self) -> list[Peer]:
        return self.list_peers(include_revoked=False)


def _create_private_file(path: Path) -> None:
    """Create the database file as 0600 before SQLite opens it: it holds PSKs."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        pass
