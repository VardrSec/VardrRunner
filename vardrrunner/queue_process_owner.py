"""Process ownership for a single request in its guarded Linux PID namespace."""

import os
import signal
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from vardrrunner.execution_control import Control

_ACTIVE = ContextVar("queue_process_owner", default=False)
_WALL = 0x40000000


def _empty() -> bool:
    # The namespace's PID 1 adopts the descendants that outlive the tool.
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG | _WALL)  # type: ignore[attr-defined]
        except InterruptedError:
            continue
        except ChildProcessError:
            return True
        if pid == 0:
            return False


@contextmanager
def activate() -> Iterator[None]:
    if sys.platform != "linux" or os.getpid() != 1 or os.getppid() != 0 or os.geteuid() != 10001:
        raise RuntimeError("The selected request requires its own Linux PID namespace")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    if (
        status["NoNewPrivs"].strip() != "1"
        or any(int(status[key], 16) for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"))
        or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
        or signal.SIGCHLD in signal.pthread_sigmask(signal.SIG_BLOCK, [])
        or not _empty()
    ):
        raise RuntimeError("The selected request could not establish exclusive process ownership")
    token = _ACTIVE.set(True)
    try:
        yield
    finally:
        _ACTIVE.reset(token)


def active() -> bool:
    return _ACTIVE.get()


def run(
    cmd: list[str], seconds: int, observer: Callable[[int], None] | None, control: "Control"
) -> int:
    from vardrrunner import execution_control, launch_guard, runner

    if not active() or not _empty():
        raise execution_control.ExecutionStopped("queue_process_ownership_unavailable", False)
    try:
        process = runner._spawn_tool(cmd)
    except OSError as exc:
        raise execution_control.ExecutionStopped("launch_or_containment_uncertain", False) from exc
    deadline = time.monotonic() + seconds
    reason = None
    force_at = None
    give_up_at = None
    try:
        if observer is not None:
            observer(process.pid)
        while True:
            now = time.monotonic()
            reason = reason or control.stop_reason()
            if launch_guard.timeout(seconds) <= 0:
                reason = reason or "authorization_deadline"
            if now >= deadline:
                reason = reason or "tool_timeout"
            code = process.poll()
            if code is not None:
                if _empty():
                    if reason:
                        raise execution_control.ExecutionStopped(reason, True, tree_drained=True)
                    control.tree_drained = True
                    return code
                reason = reason or "descendants_after_tool_exit"
            if reason:
                if give_up_at is not None and now >= give_up_at:
                    raise execution_control.ExecutionStopped(reason, False, pid=process.pid)
                if force_at is None and give_up_at is None:
                    _signal_group(process.pid, signal.SIGTERM)
                    force_at = now + control.grace
                elif force_at is not None and now >= force_at:
                    _signal_group(process.pid, signal.SIGKILL)  # type: ignore[attr-defined]
                    force_at, give_up_at = None, now + 2
            time.sleep(0.02)
    except execution_control.ExecutionStopped:
        raise
    except BaseException as exc:
        try:
            _signal_group(process.pid, signal.SIGKILL)  # type: ignore[attr-defined]
        except OSError:
            pass
        raise execution_control.ExecutionStopped(
            "queue_child_observation_uncertain", False, pid=process.pid
        ) from exc


def _signal_group(pid: int, sig: int) -> None:
    try:
        os.killpg(pid, sig)  # type: ignore[attr-defined]
    except ProcessLookupError:
        pass
