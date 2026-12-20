"""The event bus.

The append-only JSONL file *is* the bus. Any process, including a short-lived
CLI command, publishes by appending one line with a single ``O_APPEND`` write,
so lines from concurrent publishers never interleave. A long-running bus
process (Phase 0, still to do) tails the file and fans it out over a Unix
socket to live subscribers.
"""

import os
from collections.abc import Callable, Iterator
from pathlib import Path

from netguard.events.schema import Event

Publisher = Callable[[Event], None]


def publish(event: Event, log_path: Path) -> None:
    """Append one event to the log as a single JSON line."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    line = (event.model_dump_json() + "\n").encode()
    fd = os.open(log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    try:
        written = os.write(fd, line)
    finally:
        os.close(fd)
    if written != len(line):
        raise OSError(f"short write to {log_path}: {written} of {len(line)} bytes")


def read_events(log_path: Path) -> Iterator[Event]:
    """Yield every event in the log, oldest first."""
    with log_path.open("rb") as f:
        for raw in f:
            if raw.strip():
                yield Event.model_validate_json(raw)


class JsonlPublisher:
    """A :data:`Publisher` bound to one log file."""

    def __init__(self, log_path: Path) -> None:
        self.log_path = log_path

    def __call__(self, event: Event) -> None:
        publish(event, self.log_path)
