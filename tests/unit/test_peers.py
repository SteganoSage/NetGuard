from collections.abc import Iterator
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from netguard.vpn.peers import (
    InvalidPeerName,
    PeerAlreadyRevoked,
    PeerExists,
    PeerNotFound,
    PeerStore,
    PoolExhausted,
    allocate,
)
from tests.conftest import fixed_key

NET = IPv4Network("10.8.0.0/24")


@pytest.fixture
def store() -> Iterator[PeerStore]:
    s = PeerStore(":memory:")
    yield s
    s.close()


def test_allocate_skips_server_address() -> None:
    assert allocate(NET, set()) == IPv4Address("10.8.0.2")


def test_allocate_skips_taken() -> None:
    taken = {IPv4Address("10.8.0.2"), IPv4Address("10.8.0.3")}
    assert allocate(NET, taken) == IPv4Address("10.8.0.4")


def test_allocate_exhausted() -> None:
    small = IPv4Network("10.9.0.0/30")  # hosts .1 (server) and .2
    assert allocate(small, set()) == IPv4Address("10.9.0.2")
    with pytest.raises(PoolExhausted):
        allocate(small, {IPv4Address("10.9.0.2")})


def test_add_and_get(store: PeerStore) -> None:
    p = store.add("phone", fixed_key(1), NET, psk=fixed_key(2))
    assert p.name == "phone" and p.tunnel_ip == IPv4Address("10.8.0.2")
    assert p.psk == fixed_key(2) and p.active
    assert store.get("phone") == p
    assert store.by_ip("10.8.0.2") == p
    assert store.by_public_key(fixed_key(1)) == p


def test_addresses_are_sequential(store: PeerStore) -> None:
    ips = [store.add(f"d{i}", fixed_key(i), NET).tunnel_ip for i in range(3)]
    assert [str(ip) for ip in ips] == ["10.8.0.2", "10.8.0.3", "10.8.0.4"]


def test_revoked_address_is_never_reused(store: PeerStore) -> None:
    store.add("old", fixed_key(1), NET)
    store.revoke("old")
    assert store.add("new", fixed_key(2), NET).tunnel_ip == IPv4Address("10.8.0.3")


def test_revoked_peer_still_resolves_by_ip(store: PeerStore) -> None:
    store.add("old", fixed_key(1), NET)
    store.revoke("old")
    peer = store.by_ip("10.8.0.2")
    assert peer is not None and peer.name == "old" and not peer.active


def test_duplicate_name_rejected(store: PeerStore) -> None:
    store.add("phone", fixed_key(1), NET)
    with pytest.raises(PeerExists):
        store.add("phone", fixed_key(2), NET)


def test_duplicate_public_key_rejected(store: PeerStore) -> None:
    store.add("phone", fixed_key(1), NET)
    with pytest.raises(PeerExists):
        store.add("laptop", fixed_key(1), NET)


@pytest.mark.parametrize("bad", ["", "Phone", "-x", "a" * 33, "my phone", "x\n", "x/y"])
def test_invalid_names_rejected(store: PeerStore, bad: str) -> None:
    with pytest.raises(InvalidPeerName):
        store.add(bad, fixed_key(1), NET)


def test_revoke_errors(store: PeerStore) -> None:
    with pytest.raises(PeerNotFound):
        store.revoke("ghost")
    store.add("phone", fixed_key(1), NET)
    store.revoke("phone")
    with pytest.raises(PeerAlreadyRevoked):
        store.revoke("phone")


def test_active_excludes_revoked(store: PeerStore) -> None:
    store.add("a", fixed_key(1), NET)
    store.add("b", fixed_key(2), NET)
    store.revoke("a")
    assert [p.name for p in store.active()] == ["b"]
    assert [p.name for p in store.list_peers()] == ["a", "b"]


def test_delete_unissued_frees_the_address(store: PeerStore) -> None:
    store.add("a", fixed_key(1), NET)
    store.delete_unissued("a")
    assert store.get("a") is None
    assert store.add("b", fixed_key(2), NET).tunnel_ip == IPv4Address("10.8.0.2")


def test_database_file_is_private_and_persistent(tmp_path: Path) -> None:
    path = tmp_path / "state" / "peers.db"
    with PeerStore(path) as s:
        s.add("phone", fixed_key(1), NET)
    assert path.stat().st_mode & 0o777 == 0o600
    with PeerStore(path) as s:
        assert s.require("phone").tunnel_ip == IPv4Address("10.8.0.2")


ops = st.lists(st.tuples(st.sampled_from(["add", "revoke"]), st.integers(0, 15)), max_size=60)


@given(ops)
def test_never_hands_out_an_address_twice(sequence: list[tuple[str, int]]) -> None:
    with PeerStore(":memory:") as s:
        handed_out: list[IPv4Address] = []
        for op, n in sequence:
            name = f"p{n}"
            if op == "add" and s.get(name) is None:
                handed_out.append(s.add(name, fixed_key(n), NET).tunnel_ip)
            elif op == "revoke" and (p := s.get(name)) is not None and p.active:
                s.revoke(name)
        assert len(handed_out) == len(set(handed_out))
        assert IPv4Address("10.8.0.1") not in handed_out
