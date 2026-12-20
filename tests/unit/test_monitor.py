from netguard.vpn.monitor import HandshakeTracker

A = "A" * 43 + "="
NAMES = {A: "phone"}


def states(events: list) -> list[tuple[str | None, str]]:  # type: ignore[type-arg]
    return [(e.subject, e.detail["state"]) for e in events]


def test_up_and_down_only_on_change() -> None:
    t = HandshakeTracker(NAMES.get)
    assert t.update({A: 0}, now=1000) == []  # never handshaked: still down, no event
    assert states(t.update({A: 990}, now=1000)) == [("phone", "up")]
    assert t.update({A: 990}, now=1100) == []  # 110 s old: still fresh
    assert t.update({A: 1100}, now=1150) == []  # a rekey is not an event
    assert states(t.update({A: 1100}, now=1290)) == [("phone", "down")]  # 190 s: stale
    assert t.update({A: 1100}, now=1400) == []
    assert states(t.update({A: 1395}, now=1400)) == [("phone", "up")]


def test_event_time_comes_from_now() -> None:
    [event] = HandshakeTracker(NAMES.get).update({A: 990}, now=1000)
    assert event.ts.timestamp() == 1000
    assert event.detail["last_handshake"] == 990


def test_unknown_peer_uses_public_key_as_subject() -> None:
    [event] = HandshakeTracker(NAMES.get).update({"B" * 43 + "=": 990}, now=1000)
    assert event.subject == "B" * 43 + "="


def test_removed_peer_is_forgotten() -> None:
    t = HandshakeTracker(NAMES.get)
    t.update({A: 990}, now=1000)
    assert t.update({}, now=1010) == []
    assert states(t.update({A: 1005}, now=1010)) == [("phone", "up")]  # seen as new again
