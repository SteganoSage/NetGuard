"""Turn ``wg show latest-handshakes`` polls into ``handshake`` events.

WireGuard re-handshakes about every two minutes while traffic flows, so an
event per handshake would flood the bus. The tracker emits only when a peer
*changes state*: stale to fresh is ``up``, fresh to stale is ``down``.

Time is passed in, so tests can drive it with a fake clock.
"""

from collections.abc import Callable
from datetime import UTC, datetime

from netguard.events import Event, Source

STALE_AFTER = 180.0  # seconds; WireGuard rejects a session after 180 s without rekeying


class HandshakeTracker:
    def __init__(
        self, name_for: Callable[[str], str | None], stale_after: float = STALE_AFTER
    ) -> None:
        self._name_for = name_for
        self._stale_after = stale_after
        self._up: dict[str, bool] = {}

    def update(self, handshakes: dict[str, int], now: float) -> list[Event]:
        events: list[Event] = []
        for pub, last in handshakes.items():
            fresh = last > 0 and now - last <= self._stale_after
            if fresh == self._up.get(pub, False):
                continue
            self._up[pub] = fresh
            events.append(
                Event(
                    source=Source.VPN,
                    kind="handshake",
                    ts=datetime.fromtimestamp(now, UTC),
                    subject=self._name_for(pub) or pub,
                    detail={
                        "state": "up" if fresh else "down",
                        "public_key": pub,
                        "last_handshake": last or None,
                    },
                )
            )
        for gone in self._up.keys() - handshakes.keys():  # removed from the interface
            del self._up[gone]
        return events
