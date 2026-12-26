"""An async client for DNSentinel's event socket.

One connection carries both directions: query events stream in, and commands
go out, each answered by one reply line, in order. A background task reads the
socket: replies complete the oldest pending command, and events go to a
bounded queue. If NetGuard falls behind, the oldest queued events are dropped
and counted, so reading never blocks DNSentinel (which drops events for a
reader more than 4 MB behind anyway).

The socket is mode 0600, so the process must run as DNSentinel's user.
"""

import asyncio
import contextlib
import json
from collections import deque
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from types import TracebackType
from typing import Any, Self

from netguard.dns.protocol import DnsQuery, Dropped, ProtocolError, Reply, parse_line
from netguard.errors import NetGuardError

DEFAULT_SOCKET = Path("/run/dnsentinel/events.sock")
_LINE_LIMIT = 16 * 1024 * 1024  # a list_rules reply with thousands of rules is one long line


class DnsCommandError(NetGuardError):
    pass


class DnsConnectionError(NetGuardError):
    pass


class EventSocket:
    def __init__(
        self, path: Path = DEFAULT_SOCKET, *, queue_size: int = 10_000, timeout: float = 5.0
    ) -> None:
        self.path = path
        self.timeout = timeout
        self.dropped_locally = 0  # events NetGuard itself discarded because its queue was full
        self.dropped_upstream = 0  # events DNSentinel reported dropping
        self._queue: asyncio.Queue[DnsQuery | None] = asyncio.Queue(queue_size)
        self._pending: deque[asyncio.Future[Reply]] = deque()
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._pump_task: asyncio.Task[None] | None = None
        self._closed = False
        self._eof = False  # DNSentinel closed its end

    # -- lifecycle --------------------------------------------------------

    async def connect(self) -> None:
        try:
            self._reader, self._writer = await asyncio.open_unix_connection(
                str(self.path), limit=_LINE_LIMIT
            )
        except PermissionError as e:
            raise DnsConnectionError(
                f"permission denied on {self.path}: the socket is mode 0600, so run as "
                "DNSentinel's user"
            ) from e
        except OSError as e:
            raise DnsConnectionError(f"cannot connect to DNSentinel at {self.path}: {e}") from e
        self._pump_task = asyncio.create_task(self._pump(), name="dnsentinel-pump")

    async def close(self) -> None:
        self._closed = True
        if self._writer is not None:
            self._writer.close()
            with contextlib.suppress(OSError, ConnectionError):
                await self._writer.wait_closed()
        if self._pump_task is not None:
            self._pump_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._pump_task

    async def __aenter__(self) -> Self:
        await self.connect()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    # -- reading ----------------------------------------------------------

    async def _pump(self) -> None:
        reader = self._reader
        if reader is None:
            return
        try:
            while line := await reader.readline():
                try:
                    msg = parse_line(line)
                except ProtocolError:
                    continue  # one bad line must not stop the stream
                if isinstance(msg, Reply):
                    if self._pending:
                        fut = self._pending.popleft()
                        if not fut.done():
                            fut.set_result(msg)
                elif isinstance(msg, Dropped):
                    self.dropped_upstream += msg.count
                elif isinstance(msg, DnsQuery):
                    self._enqueue(msg)
        finally:
            self._eof = True
            for fut in self._pending:
                if not fut.done():
                    fut.set_exception(DnsConnectionError("DNSentinel closed the event socket"))
            self._pending.clear()
            self._enqueue(None)  # wakes up readers of events()

    def _enqueue(self, item: DnsQuery | None) -> None:
        while True:
            try:
                self._queue.put_nowait(item)
                return
            except asyncio.QueueFull:
                self._queue.get_nowait()  # drop the oldest
                self.dropped_locally += 1

    async def events(self) -> AsyncIterator[DnsQuery]:
        """Every query event, until the connection closes."""
        while (item := await self._queue.get()) is not None:
            yield item

    async def wait_for(self, predicate: Callable[[DnsQuery], bool], timeout: float) -> DnsQuery | None:
        """The first query that matches ``predicate``, or None after ``timeout`` seconds."""
        try:
            async with asyncio.timeout(timeout):
                async for query in self.events():
                    if predicate(query):
                        return query
        except TimeoutError:
            pass
        return None

    # -- commands ---------------------------------------------------------

    async def command(self, op: str, **fields: Any) -> Reply:
        if self._writer is None or self._closed:
            raise DnsConnectionError("not connected")
        if self._eof:
            raise DnsConnectionError("DNSentinel closed the event socket")
        fut: asyncio.Future[Reply] = asyncio.get_running_loop().create_future()
        # Append and write with no await in between, so replies match commands in order.
        self._pending.append(fut)
        try:
            self._writer.write((json.dumps({"op": op, **fields}) + "\n").encode())
            await self._writer.drain()
        except (OSError, ConnectionError) as e:
            raise DnsConnectionError(f"lost the connection to DNSentinel: {e}") from e
        try:
            async with asyncio.timeout(self.timeout):
                reply = await fut
        except TimeoutError as e:
            raise DnsCommandError(f"DNSentinel did not answer {op!r} in {self.timeout} s") from e
        if not reply.ok:
            raise DnsCommandError(f"DNSentinel refused {op!r}: {reply.error}")
        return reply

    async def ping(self) -> None:
        await self.command("ping")

    async def add_rule(
        self,
        domain: str,
        ttl: int,
        *,
        client: str | None = None,
        reason: str = "",
        score: float | None = None,
        source: str = "netguard",
    ) -> int:
        """Block ``domain`` (and names below it) for ``ttl`` seconds. Returns the rule id."""
        fields: dict[str, Any] = {"domain": domain, "ttl": ttl, "reason": reason, "source": source}
        if client is not None:
            fields["client"] = client
        if score is not None:
            fields["score"] = score
        reply = await self.command("add_rule", **fields)
        return int(reply.field("id"))

    async def remove_rule(self, rule_id: int) -> None:
        await self.command("remove_rule", id=rule_id)

    async def list_rules(self) -> list[dict[str, Any]]:
        rules = (await self.command("list_rules")).field("rules")
        return list(rules) if rules else []
