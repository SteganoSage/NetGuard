"""Which peer owns a tunnel IP, so DNS events and alerts can name the device.

Revoked peers still resolve, flagged as revoked: their addresses are never
reused, so an old event always points at the right device.

Lookups are cached briefly. Another process (``netguard peer add``) may change
the store, so the cache expires after ``ttl`` seconds instead of being
invalidated from inside this process only.
"""

import time
from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import IPv4Address, ip_address

from netguard.vpn.peers import PeerStore


@dataclass(frozen=True, slots=True)
class PeerRef:
    name: str
    active: bool


class PeerDirectory:
    def __init__(
        self,
        store: PeerStore,
        *,
        ttl: float = 10.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._store = store
        self._ttl = ttl
        self._clock = clock
        self._cache: dict[str, tuple[float, PeerRef | None]] = {}

    def name_for_ip(self, ip: str | IPv4Address) -> PeerRef | None:
        try:
            key = str(ip_address(str(ip)))
        except ValueError:
            return None
        now = self._clock()
        hit = self._cache.get(key)
        if hit is not None and now - hit[0] < self._ttl:
            return hit[1]
        peer = self._store.by_ip(key)
        ref = PeerRef(peer.name, peer.active) if peer is not None else None
        self._cache[key] = (now, ref)
        return ref

    def clear(self) -> None:
        self._cache.clear()
