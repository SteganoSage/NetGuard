"""Test doubles shared by the unit tests."""

import subprocess
from collections.abc import Sequence
from typing import Any


class FakeRunner:
    """Stands in for subprocess.run: records every call and returns canned output.

    ``outputs`` maps argv *without* the program name to stdout (handy for ``wg``).
    ``errors`` maps the full argv to an stderr message and makes that call fail.
    ``fail`` makes every call whose argv contains that word fail.
    """

    def __init__(
        self,
        outputs: dict[tuple[str, ...], str] | None = None,
        fail: str | None = None,
        errors: dict[tuple[str, ...], str] | None = None,
    ) -> None:
        self.outputs = outputs or {}
        self.fail = fail
        self.errors = errors or {}
        self.calls: list[tuple[list[str], str | None]] = []

    def __call__(
        self, argv: Sequence[str], *, input: str | None = None, **_: Any
    ) -> subprocess.CompletedProcess[str]:
        argv = list(argv)
        self.calls.append((argv, input))
        if tuple(argv) in self.errors:
            return subprocess.CompletedProcess(argv, 1, "", self.errors[tuple(argv)])
        if self.fail is not None and self.fail in argv:
            return subprocess.CompletedProcess(argv, 1, "", f"{self.fail} failed")
        return subprocess.CompletedProcess(argv, 0, self.outputs.get(tuple(argv[1:]), ""), "")

    @property
    def argvs(self) -> list[list[str]]:
        return [argv for argv, _ in self.calls]
