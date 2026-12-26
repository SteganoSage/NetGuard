from collections.abc import Iterator
from ipaddress import IPv4Address, IPv4Network

import pytest

from netguard.dns.attribution import tag
from netguard.dns.protocol import DnsQuery, parse_line
from netguard.vpn.directory import PeerDirectory, PeerRef
from netguard.vpn.peers import PeerStore
from tests.conftest import fixed_key
from tests.unit.dnsentinel_fake import QUERY_LINES

NET = IPv4Network("10.8.0.0/24")


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def store() -> Iterator[PeerStore]:
    s = PeerStore(":memory:")
    s.add("phone", fixed_key(10), NET)  # 10.8.0.2
    s.add("laptop", fixed_key(11), NET)  # 10.8.0.3
    yield s
    s.close()


def test_resolves_peers(store: PeerStore) -> None:
    d = PeerDirectory(store)
    assert d.name_for_ip("10.8.0.2") == PeerRef("phone", active=True)
    assert d.name_for_ip(IPv4Address("10.8.0.3")) == PeerRef("laptop", active=True)
    assert d.name_for_ip("10.8.0.99") is None


@pytest.mark.parametrize("bad", ["", "not-an-ip", "10.8.0.2:53"])
def test_garbage_addresses_resolve_to_nothing(store: PeerStore, bad: str) -> None:
    assert PeerDirectory(store).name_for_ip(bad) is None


def test_revoked_peers_still_resolve(store: PeerStore) -> None:
    store.revoke("phone")
    assert PeerDirectory(store).name_for_ip("10.8.0.2") == PeerRef("phone", active=False)


def test_cache_expires_after_ttl(store: PeerStore) -> None:
    clock = Clock()
    d = PeerDirectory(store, ttl=10, clock=clock)
    assert d.name_for_ip("10.8.0.4") is None
    store.add("tablet", fixed_key(12), NET)  # another process could do this
    clock.t += 9
    assert d.name_for_ip("10.8.0.4") is None  # still cached
    clock.t += 1
    assert d.name_for_ip("10.8.0.4") == PeerRef("tablet", active=True)


def test_clear_drops_the_cache(store: PeerStore) -> None:
    d = PeerDirectory(store, clock=Clock())
    assert d.name_for_ip("10.8.0.2") == PeerRef("phone", active=True)
    store.revoke("phone")
    d.clear()
    assert d.name_for_ip("10.8.0.2") == PeerRef("phone", active=False)


def _fixture_query(client: str) -> DnsQuery:
    q = parse_line(QUERY_LINES[0])
    assert isinstance(q, DnsQuery)
    return q.model_copy(update={"client": client})


def test_captured_query_is_tagged_with_its_peer(store: PeerStore) -> None:
    """Day 19 check: a real DNSentinel line, attributed to the device that sent it."""
    d = PeerDirectory(store)
    assert tag(_fixture_query("10.8.0.2"), d).label == "phone"
    store.revoke("laptop")
    d.clear()
    assert tag(_fixture_query("10.8.0.3"), d).label == "laptop (revoked)"
    assert tag(_fixture_query("10.8.0.50"), d).label == "10.8.0.50"
    assert tag(_fixture_query("10.8.0.2"), None).label == "10.8.0.2"
