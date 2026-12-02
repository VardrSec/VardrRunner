"""Locally enforced queue resource ceilings."""

from __future__ import annotations

import os
import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path

ENV_MAX_TARGETS = "VARDRRUNNER_MAX_TARGETS"
ENV_MAX_ARTIFACT_MB = "VARDRRUNNER_MAX_ARTIFACT_MB"
ENV_MAX_CONCURRENT_JOBS = "VARDRRUNNER_MAX_CONCURRENT_JOBS"
ENV_MIN_FREE_DISK_MB = "VARDRRUNNER_MIN_FREE_DISK_MB"


class ResourceLimitError(RuntimeError):
    """A local resource policy is invalid or would be exceeded."""


@dataclass(frozen=True)
class RunnerLimits:
    max_targets: int = 500
    max_artifact_bytes: int = 100 * 1024**2
    max_concurrent_jobs: int = 1
    min_free_disk_bytes: int = 512 * 1024**2


DEFAULT_LIMITS = RunnerLimits()
MAX_REPORT_LINE_BYTES = 2 * 1024**2
MAX_REPORT_LINES = 100_000
_REPORT_LIMIT: ContextVar[int | None] = ContextVar("report_limit", default=None)


@contextmanager
def report_limit(maximum_bytes: int) -> Iterator[None]:
    """Apply the strictest local or job-specific ceiling throughout a handler call."""
    token = _REPORT_LIMIT.set(min(report_byte_limit(), maximum_bytes))
    try:
        yield
    finally:
        _REPORT_LIMIT.reset(token)


def report_byte_limit() -> int:
    selected = _REPORT_LIMIT.get()
    return load_limits().max_artifact_bytes if selected is None else selected


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ResourceLimitError(f"{name} must be an integer") from exc
    if not minimum <= value <= maximum:
        raise ResourceLimitError(f"{name} must be between {minimum} and {maximum}")
    return value


def load_limits() -> RunnerLimits:
    return RunnerLimits(
        max_targets=_env_int(ENV_MAX_TARGETS, 500, 1, 100_000),
        max_artifact_bytes=_env_int(ENV_MAX_ARTIFACT_MB, 100, 1, 10_240) * 1024**2,
        max_concurrent_jobs=_env_int(ENV_MAX_CONCURRENT_JOBS, 1, 1, 8),
        min_free_disk_bytes=_env_int(ENV_MIN_FREE_DISK_MB, 512, 0, 1_048_576) * 1024**2,
    )


def ensure_free_space(path: Path, minimum_bytes: int) -> int:
    """Return free bytes or raise before claim when the local reserve is breached."""
    target = path
    while not target.exists() and target != target.parent:
        target = target.parent
    try:
        free = shutil.disk_usage(target).free
    except OSError as exc:
        raise ResourceLimitError("could not determine free disk space") from exc
    if free < minimum_bytes:
        raise ResourceLimitError(
            f"free disk reserve breached ({free // 1024**2} MiB available; "
            f"{minimum_bytes // 1024**2} MiB required)"
        )
    return free


def enforce_artifact(path: Path, maximum_bytes: int) -> int:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ResourceLimitError("could not inspect output artifact") from exc
    _check_size(size, maximum_bytes)
    return size


def _check_size(size: int, maximum_bytes: int) -> None:
    if size > maximum_bytes:
        raise ResourceLimitError(
            f"artifact exceeds local limit ({size // 1024**2} MiB; "
            f"maximum {maximum_bytes // 1024**2} MiB)"
        )


def read_report(path: Path) -> bytes:
    """Check the opened file before allocating, and detect growth during the read."""
    maximum = report_byte_limit()
    with path.open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        _check_size(size, maximum)
        data = stream.read(size)
        if len(data) != size or stream.read(1):
            raise ResourceLimitError("report size changed while being read")
        return data


def report_lines(path: Path, maximum_bytes: int | None = None) -> Iterator[bytes]:
    """Yield bounded binary lines, counting every byte and physical line."""
    remaining = report_byte_limit() if maximum_bytes is None else maximum_bytes
    with path.open("rb") as stream:
        _check_size(os.fstat(stream.fileno()).st_size, remaining)
        for number in range(1, MAX_REPORT_LINES + 2):
            line = stream.readline(min(remaining, MAX_REPORT_LINE_BYTES) + 1)
            if not line:
                return
            if len(line) > remaining:
                raise ResourceLimitError("artifact exceeds local limit while reading")
            if len(line) > MAX_REPORT_LINE_BYTES:
                raise ResourceLimitError("report line exceeds local byte limit")
            if number > MAX_REPORT_LINES:
                raise ResourceLimitError("report exceeds local line count limit")
            remaining -= len(line)
            yield line
