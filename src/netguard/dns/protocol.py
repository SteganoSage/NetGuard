"""The messages on DNSentinel's event socket.

The format is DNSentinel's, captured from a running resolver in
``tests/fixtures/dnsentinel/`` (see ``commands.md`` there). Unknown fields are
ignored and unknown message types are skipped, so a newer DNSentinel that adds
fields does not break NetGuard.
"""

import json
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from netguard.errors import NetGuardError


class ProtocolError(NetGuardError):
    pass


class DnsQuery(BaseModel):
    """One answered query."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    type: Literal["query"] = "query"
    timestamp: float
    client: str
    transport: str
    qname: str
    qtype: str
    rcode: str
    answers: int
    response_size: int
    latency_us: int
    action: str
    rule: str | None = None
    dga: float | None = None

    @property
    def ts(self) -> datetime:
        return datetime.fromtimestamp(self.timestamp, UTC)

    @property
    def blocked(self) -> bool:
        return self.action not in ("answer", "refused", "rate_limited", "rejected")


class Reply(BaseModel):
    """The answer to one command. The op's own fields (id, rules, ...) are kept as extras."""

    model_config = ConfigDict(frozen=True, extra="allow")

    type: Literal["reply"] = "reply"
    op: str
    ok: bool
    error: str | None = None

    def field(self, name: str) -> Any:
        return (self.model_extra or {}).get(name)


class Dropped(BaseModel):
    """DNSentinel dropped ``count`` events because this reader fell behind."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    type: Literal["dropped"] = "dropped"
    count: int


Message = Annotated[DnsQuery | Reply | Dropped, Field(discriminator="type")]
_MESSAGE: TypeAdapter[DnsQuery | Reply | Dropped] = TypeAdapter(Message)
_KNOWN = {"query", "reply", "dropped"}


def parse_line(line: str | bytes) -> DnsQuery | Reply | Dropped | None:
    """Parse one line from the socket. Returns None for blank lines and unknown types."""
    if not line.strip():
        return None
    try:
        raw = json.loads(line)
    except json.JSONDecodeError as e:
        raise ProtocolError(f"not JSON: {line[:80]!r}") from e
    if not isinstance(raw, dict):
        raise ProtocolError(f"expected a JSON object, got {type(raw).__name__}")
    if raw.get("type") not in _KNOWN:
        return None  # a newer DNSentinel's message type: skip it rather than fail
    try:
        return _MESSAGE.validate_python(raw)
    except ValidationError as e:
        raise ProtocolError(f"malformed {raw.get('type')} message: {e}") from e
