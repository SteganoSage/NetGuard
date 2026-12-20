"""Errors that the CLI reports as a message, without a traceback."""


class NetGuardError(Exception):
    """Base class for expected failures: bad input, missing setup, a failed tool call."""
