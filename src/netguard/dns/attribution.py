"""Tag each DNS query with the VPN peer that sent it.

DNSentinel only knows client addresses. Every peer has its own tunnel address,
and revoked addresses are never reused, so the address names the device.
"""

from collections.abc import AsyncIterator
from dataclasses import dataclass

from netguard.dns.protocol import DnsQuery
from netguard.vpn.directory import PeerDirectory, PeerRef


@dataclass(frozen=True, slots=True)
class PeerQuery:
    query: DnsQuery
    peer: PeerRef | None
    """None when the address belongs to no peer (DNSentinel refuses such clients anyway)."""

    @property
    def label(self) -> str:
        if self.peer is None:
            return self.query.client
        return self.peer.name if self.peer.active else f"{self.peer.name} (revoked)"


def tag(query: DnsQuery, directory: PeerDirectory | None) -> PeerQuery:
    return PeerQuery(query, directory.name_for_ip(query.client) if directory else None)


async def tag_queries(
    queries: AsyncIterator[DnsQuery], directory: PeerDirectory | None
) -> AsyncIterator[PeerQuery]:
    async for query in queries:
        yield tag(query, directory)
