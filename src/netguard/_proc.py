"""The one way NetGuard runs external tools (wg, ip, nft).

Argument lists only, never a shell. Secrets go on stdin. The runner is a
parameter, so tests can swap in a fake and assert on the exact commands.
"""

import subprocess
from collections.abc import Callable, Sequence

from netguard.errors import NetGuardError

Runner = Callable[..., subprocess.CompletedProcess[str]]


class ToolError(NetGuardError):
    def __init__(self, argv: Sequence[str], reason: str) -> None:
        self.argv = list(argv)
        self.reason = reason
        super().__init__(f"`{' '.join(argv)}` failed: {reason or 'no error output'}")


def run_tool(
    run: Runner,
    argv: Sequence[str],
    *,
    stdin: str | None = None,
    timeout: float = 10,
    missing_hint: str = "",
) -> str:
    """Run ``argv`` and return its stdout, or raise :class:`ToolError`."""
    try:
        res = run(
            list(argv), input=stdin, capture_output=True, text=True, timeout=timeout, check=False
        )
    except FileNotFoundError as e:
        raise ToolError(argv, f"{argv[0]} is not installed {missing_hint}".strip()) from e
    except subprocess.TimeoutExpired as e:
        raise ToolError(argv, "timed out") from e
    if res.returncode != 0:
        raise ToolError(argv, res.stderr.strip())
    return res.stdout
