"""Event schema, version 1.

Every component (VPN, detector, DNS, honeypot, controller) reports through
:class:`Event`. Add a new ``kind`` rather than a new schema; changing the fields
means bumping ``v``.
"""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

SCHEMA_VERSION = 1


class Source(StrEnum):
    VPN = "vpn"
    DETECTOR = "detector"
    DNS = "dns"
    HONEYPOT = "honeypot"
    CONTROLLER = "controller"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Position in the order info < low < medium < high < critical."""
        return _RANK[self]


_RANK: dict[Severity, int] = {s: i for i, s in enumerate(Severity)}


def _new_id() -> str:
    return uuid4().hex


def _now() -> datetime:
    return datetime.now(UTC)


class Event(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    v: Literal[1] = 1
    id: str = Field(default_factory=_new_id, min_length=1)
    ts: AwareDatetime = Field(default_factory=_now)
    source: Source
    kind: str = Field(pattern=r"^[a-z][a-z0-9_]*$", max_length=64)
    severity: Severity = Severity.INFO
    subject: str | None = None
    detail: dict[str, Any] = Field(default_factory=dict)
