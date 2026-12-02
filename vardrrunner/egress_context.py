"""Process-local handoff from the Linux queue firewall bootstrap."""

from __future__ import annotations

import ctypes
import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache

from vardrrunner import config

RUNNER_GID = 10001
MANAGEMENT_GID = 10002


class GuardError(RuntimeError):
    """Queued execution requires an installed, process-bound egress policy."""


@dataclass(frozen=True)
class Binding:
    pid: int
    job_id: str | None
    origin: str


_binding: Binding | None = None


@lru_cache(maxsize=1)
def _setfsgid():
    function = ctypes.CDLL(None).setfsgid
    function.argtypes = [ctypes.c_uint]
    function.restype = ctypes.c_int
    return function


def activate(job_id: str | None, map_url: str) -> None:
    """Called once, after the bootstrap installs the firewall and drops privileges."""
    global _binding
    if (
        _binding is not None
        or sys.platform != "linux"
        or os.getresuid() != (10001, 10001, 10001)
        or os.getresgid() != (RUNNER_GID, RUNNER_GID, MANAGEMENT_GID)
        or _setfsgid()(-1) != RUNNER_GID
        or (job_id is not None and (not isinstance(job_id, str) or not job_id))
    ):
        raise GuardError("invalid queue firewall handoff")
    origin = config.url_origin(map_url)
    if not origin.startswith("https://"):
        raise GuardError("queue management origin must use HTTPS")
    _binding = Binding(os.getpid(), job_id, origin)


def current() -> Binding | None:
    binding = _binding
    return binding if binding is not None and binding.pid == os.getpid() else None


def require() -> Binding:
    binding = current()
    if binding is None:
        raise GuardError("queued jobs require the installed VardrSec egress guard")
    return binding


@contextmanager
def management_socket() -> Iterator[None]:
    """Switch only the calling thread for the creation of a Map transport socket."""
    require()
    setfsgid = _setfsgid()
    if setfsgid(-1) != RUNNER_GID:
        raise GuardError("unexpected socket group before management connection")
    try:
        setfsgid(MANAGEMENT_GID)
        if setfsgid(-1) != MANAGEMENT_GID:
            raise GuardError("management socket group unavailable")
        yield
    finally:
        setfsgid(RUNNER_GID)
        if setfsgid(-1) != RUNNER_GID:
            # Continuing the process here would give later work management sockets.
            os._exit(125)
