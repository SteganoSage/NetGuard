import asyncio
from collections.abc import Coroutine
from pathlib import Path
from typing import Any

import pytest

from netguard.dns.client import DnsCommandError, DnsConnectionError, EventSocket
from netguard.dns.protocol import DnsQuery
from tests.unit.dnsentinel_fake import QUERY_LINES, FakeDnsentinel, socket_dir


def run(coro: Coroutine[Any, Any, Any]) -> Any:
    return asyncio.run(asyncio.wait_for(coro, 5))


@pytest.fixture
def sock() -> Any:
    with socket_dir() as d:
        yield d / "events.sock"


def test_streams_queries_until_the_socket_closes(sock: Path) -> None:
    async def main() -> list[DnsQuery]:
        fake = FakeDnsentinel(sock, lines=QUERY_LINES, close_after_lines=True)
        async with fake.running(), EventSocket(sock) as es:
            return [q async for q in es.events()]

    queries = run(main())
    assert [q.qname for q in queries][:3] == ["example.com", "example.com", "github.com"]
    assert len(queries) == 7


def test_commands_get_their_own_replies_in_order(sock: Path) -> None:
    def answer(cmd: dict[str, Any]) -> dict[str, Any]:
        extra: dict[str, Any] = {"add_rule": {"id": 7}, "list_rules": {"rules": [{"id": 7}]}}
        return {"type": "reply", "op": cmd["op"], "ok": True, **extra.get(cmd["op"], {})}

    async def main() -> tuple[FakeDnsentinel, int, list[dict[str, Any]]]:
        # Queries arrive interleaved with replies; they must not be taken for replies.
        fake = FakeDnsentinel(sock, lines=QUERY_LINES[:2], answer=answer)
        async with fake.running(), EventSocket(sock) as es:
            await es.ping()
            rule_id = await es.add_rule("bad.example", 120, reason="test", score=0.9)
            rules = await es.list_rules()
            await es.remove_rule(rule_id)
            return fake, rule_id, rules

    fake, rule_id, rules = run(main())
    assert rule_id == 7 and rules == [{"id": 7}]
    assert [c["op"] for c in fake.commands] == ["ping", "add_rule", "list_rules", "remove_rule"]
    add = fake.commands[1]
    assert add == {
        "op": "add_rule",
        "domain": "bad.example",
        "ttl": 120,
        "reason": "test",
        "source": "netguard",
        "score": 0.9,
    }
    assert "client" not in add  # left out means every client
    assert fake.commands[3] == {"op": "remove_rule", "id": 7}


def test_concurrent_commands_match_replies(sock: Path) -> None:
    def answer(cmd: dict[str, Any]) -> dict[str, Any]:
        return {"type": "reply", "op": cmd["op"], "ok": True, "id": cmd["ttl"]}

    async def main() -> list[int]:
        async with FakeDnsentinel(sock, answer=answer).running(), EventSocket(sock) as es:
            return list(await asyncio.gather(*(es.add_rule(f"d{i}.x", i) for i in range(1, 21))))

    assert run(main()) == list(range(1, 21))


def test_refused_command_raises(sock: Path) -> None:
    def answer(cmd: dict[str, Any]) -> dict[str, Any]:
        return {"type": "reply", "op": cmd["op"], "ok": False, "error": "no such rule"}

    async def main() -> None:
        async with FakeDnsentinel(sock, answer=answer).running(), EventSocket(sock) as es:
            await es.remove_rule(99)

    with pytest.raises(DnsCommandError, match="no such rule"):
        run(main())


def test_unanswered_command_times_out(sock: Path) -> None:
    async def main() -> None:
        fake = FakeDnsentinel(sock, answer=lambda cmd: None)
        async with fake.running(), EventSocket(sock, timeout=0.1) as es:
            await es.ping()

    with pytest.raises(DnsCommandError, match="did not answer"):
        run(main())


def test_pending_command_fails_when_dnsentinel_goes_away(sock: Path) -> None:
    async def main() -> None:
        fake = FakeDnsentinel(sock, close_after_lines=True)
        async with fake.running(), EventSocket(sock) as es:
            await asyncio.sleep(0.05)  # the fake has hung up
            await es.ping()

    with pytest.raises(DnsConnectionError):
        run(main())


def test_bad_lines_and_unknown_types_do_not_stop_the_stream(sock: Path) -> None:
    lines = [QUERY_LINES[0], "garbage", '{"type":"future_thing"}', QUERY_LINES[2]]

    async def main() -> list[str]:
        fake = FakeDnsentinel(sock, lines=lines, close_after_lines=True)
        async with fake.running(), EventSocket(sock) as es:
            return [q.qname async for q in es.events()]

    assert run(main()) == ["example.com", "github.com"]


def test_drops_are_counted(sock: Path) -> None:
    lines = ['{"type":"dropped","count":40}', *QUERY_LINES]

    async def main() -> tuple[int, int, list[str]]:
        fake = FakeDnsentinel(sock, lines=lines, close_after_lines=True)
        async with fake.running(), EventSocket(sock, queue_size=2) as es:
            await asyncio.sleep(0.1)  # let the reader fill the queue and hit the end
            got = [q.qname async for q in es.events()]
            return es.dropped_upstream, es.dropped_locally, got

    upstream, locally, got = run(main())
    assert upstream == 40
    # 7 queries and the end-of-stream marker into a queue of 2: the newest query survives.
    assert locally == 6
    assert got == ["example.com"]  # the TXT query, the last one captured


def test_wait_for(sock: Path) -> None:
    async def main() -> tuple[DnsQuery | None, DnsQuery | None]:
        fake = FakeDnsentinel(sock, lines=QUERY_LINES)
        async with fake.running(), EventSocket(sock) as es:
            hit = await es.wait_for(lambda q: q.qtype == "TXT", timeout=1)
            miss = await es.wait_for(lambda q: q.qname == "never.example", timeout=0.1)
            return hit, miss

    hit, miss = run(main())
    assert hit is not None and hit.qtype == "TXT"
    assert miss is None


def test_missing_socket(sock: Path) -> None:
    with pytest.raises(DnsConnectionError, match="cannot connect"):
        run(EventSocket(sock).connect())


def test_command_after_close(sock: Path) -> None:
    async def main() -> None:
        async with FakeDnsentinel(sock).running():
            es = EventSocket(sock)
            await es.connect()
            await es.close()
            await es.ping()

    with pytest.raises(DnsConnectionError, match="not connected"):
        run(main())
