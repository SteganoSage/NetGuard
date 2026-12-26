"""A stand-in for DNSentinel's event socket, for client and CLI tests.

It speaks the protocol captured in ``tests/fixtures/dnsentinel/``: it sends
``lines`` to each new connection, then answers every command line with
``answer(command)`` (no reply when that returns None), and closes after the
lines when ``close_after_lines`` is set.
"""

import asyncio
import json
import tempfile
import threading
from collections.abc import Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import Any

FIXTURES = Path(__file__).parent.parent / "fixtures" / "dnsentinel"
STREAM = (FIXTURES / "stream.jsonl").read_text().splitlines()
QUERY_LINES = [line for line in STREAM if '"type":"query"' in line]

Answer = Callable[[dict[str, Any]], dict[str, Any] | None]


def ok(command: dict[str, Any]) -> dict[str, Any]:
    return {"type": "reply", "op": command.get("op"), "ok": True}


class FakeDnsentinel:
    def __init__(
        self,
        path: Path,
        *,
        lines: list[str] | None = None,
        answer: Answer = ok,
        close_after_lines: bool = False,
    ) -> None:
        self.path = path
        self.lines = lines or []
        self.answer = answer
        self.close_after_lines = close_after_lines
        self.commands: list[dict[str, Any]] = []

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        for line in self.lines:
            writer.write(line.encode() + b"\n")
        await writer.drain()
        if not self.close_after_lines:
            while raw := await reader.readline():
                command = json.loads(raw)
                self.commands.append(command)
                reply = self.answer(command)
                if reply is not None:
                    writer.write(json.dumps(reply).encode() + b"\n")
                    await writer.drain()
        writer.close()

    @asynccontextmanager
    async def running(self) -> Any:
        server = await asyncio.start_unix_server(self._handle, path=str(self.path))
        async with server:
            yield self


@contextmanager
def socket_dir() -> Iterator[Path]:
    """A short directory: a Unix socket path must fit in 108 bytes, and tmp_path may not."""
    with tempfile.TemporaryDirectory(prefix="ngdns") as d:
        yield Path(d)


@contextmanager
def in_thread(fake: FakeDnsentinel) -> Iterator[FakeDnsentinel]:
    """Run the fake on its own loop in a thread, for code that calls asyncio.run itself."""
    ready, stop = threading.Event(), None
    loop = asyncio.new_event_loop()

    async def main() -> None:
        nonlocal stop
        stop = asyncio.Event()
        async with fake.running():
            ready.set()
            await stop.wait()

    thread = threading.Thread(target=loop.run_until_complete, args=(main(),), daemon=True)
    thread.start()
    ready.wait(5)
    try:
        yield fake
    finally:
        loop.call_soon_threadsafe(stop.set)  # type: ignore[union-attr]
        thread.join(5)
        loop.close()
