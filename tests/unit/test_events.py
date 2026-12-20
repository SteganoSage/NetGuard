import multiprocessing
from datetime import datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from netguard.events import Event, JsonlPublisher, Severity, Source, publish, read_events


def test_roundtrip_through_json() -> None:
    e = Event(source=Source.VPN, kind="peer_added", subject="phone", detail={"ip": "10.8.0.2"})
    assert Event.model_validate_json(e.model_dump_json()) == e


def test_defaults() -> None:
    e = Event(source=Source.DETECTOR, kind="arp_spoof")
    assert e.v == 1
    assert e.severity is Severity.INFO
    assert e.id and e.ts.tzinfo is not None


def test_ids_are_unique() -> None:
    assert len({Event(source=Source.VPN, kind="x").id for _ in range(100)}) == 100


def test_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        Event.model_validate({"source": "vpn", "kind": "x", "bogus": 1})


def test_rejects_unknown_source() -> None:
    with pytest.raises(ValidationError):
        Event.model_validate({"source": "mars", "kind": "x"})


@pytest.mark.parametrize("kind", ["", "Peer", "1abc", "peer-added", "a b", "x" * 65])
def test_rejects_bad_kind(kind: str) -> None:
    with pytest.raises(ValidationError):
        Event(source=Source.VPN, kind=kind)


def test_rejects_naive_timestamp() -> None:
    with pytest.raises(ValidationError):
        Event(source=Source.VPN, kind="x", ts=datetime(2026, 1, 1))  # noqa: DTZ001


def test_rejects_other_schema_version() -> None:
    with pytest.raises(ValidationError):
        Event.model_validate({"v": 2, "source": "vpn", "kind": "x"})


def test_is_frozen() -> None:
    e = Event(source=Source.VPN, kind="x")
    with pytest.raises(ValidationError):
        e.kind = "y"  # type: ignore[misc]


def test_severity_order() -> None:
    assert [s.rank for s in Severity] == [0, 1, 2, 3, 4]
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.MEDIUM.rank


def test_publish_then_read(tmp_path: Path) -> None:
    log = tmp_path / "sub" / "events.jsonl"
    sent = [Event(source=Source.VPN, kind="peer_added", subject=f"p{i}") for i in range(3)]
    pub = JsonlPublisher(log)
    for e in sent:
        pub(e)
    assert list(read_events(log)) == sent
    assert len(log.read_text().splitlines()) == 3


def _publish_many(log: str, worker: int, n: int) -> None:
    for i in range(n):
        # The padding makes each line long enough that interleaving would show.
        publish(
            Event(source=Source.VPN, kind="load", detail={"w": worker, "i": i, "pad": "x" * 300}),
            Path(log),
        )


def test_concurrent_publishers_never_interleave(tmp_path: Path) -> None:
    log = tmp_path / "events.jsonl"
    ctx = multiprocessing.get_context("fork")
    procs = [ctx.Process(target=_publish_many, args=(str(log), w, 250)) for w in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join()
        assert p.exitcode == 0
    events = list(read_events(log))  # every line must parse
    assert len(events) == 1000
    assert {(e.detail["w"], e.detail["i"]) for e in events} == {
        (w, i) for w in range(4) for i in range(250)
    }
