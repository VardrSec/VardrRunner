"""Exact persistent protocol counters; legacy integer contracts stay unchanged."""

from __future__ import annotations

import re

from .codec import AuthorizationError, integer, require

MAX_SEQUENCE = (1 << 63) - 1


def sequence64(value: object, *, minimum: int = 0) -> int:
    """Parse a bounded ASCII decimal string without JavaScript number rounding."""
    if (
        type(value) is not str
        or not 1 <= len(value) <= 19
        or re.fullmatch(r"0|[1-9][0-9]{0,18}", value) is None
    ):
        raise AuthorizationError("worker_persistent_sequence")
    return integer(int(value), minimum, MAX_SEQUENCE)


def wire_sequence64(value: int, *, minimum: int = 0) -> str:
    return str(integer(value, minimum, MAX_SEQUENCE))


def parse_limits(value: object) -> tuple[int | None, int | None, str | None]:
    require(
        type(value) is dict
        and set(value) - {"selected_job_id"} == {"max_attempts", "idle_timeout_seconds"},
        "worker_persistent_limits",
    )
    assert isinstance(value, dict)
    maximum = value["max_attempts"]
    idle = value["idle_timeout_seconds"]
    selected = value.get("selected_job_id")
    if "selected_job_id" in value:
        require(
            maximum == "1"
            and type(selected) is str
            and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", selected) is not None,
            "worker_job_identity",
        )
    return (
        None if maximum is None else sequence64(maximum, minimum=1),
        None if idle is None else integer(idle, 1, 86400),
        selected,
    )
