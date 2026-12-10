"""Read optional evidence association metadata for an already selected Ordinary job."""

from __future__ import annotations

import json
import os
import re
import stat
import time
from dataclasses import dataclass

PROOF_PATH = "/inputs/ordinary-recovery.json"
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


def is_digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


@dataclass(frozen=True)
class Context:
    job_id: str
    engagement_id: str
    origin: str
    installation: dict

    def check(self, job, origin, selected, controlled, yes):
        if (
            not controlled
            or yes
            or selected != self.job_id
            or job.get("id") != self.job_id
            or job.get("engagement_id") != self.engagement_id
            or origin != self.origin
            or job.get("authorization_contract_required")
            or self.installation["expires_at"] <= time.time()
        ):
            raise ValueError("Ordinary recovery metadata does not match this locally selected job")


def load(selected, *, controlled, yes):
    if not controlled or yes or selected is None or not _UUID.fullmatch(selected):
        raise ValueError(
            "Ordinary recovery requires the existing guarded single-job scope and local confirmation"
        )
    fd = os.open(PROOF_PATH, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 4096:
            raise ValueError("Invalid Ordinary recovery input")
        raw = source.read(4097)
    if len(raw) > 4096:
        raise ValueError("Oversized Ordinary recovery input")
    value = json.loads(raw)
    if not isinstance(value, dict) or set(value) != {
        "job_id",
        "engagement_id",
        "origin",
        "installation",
    }:
        raise ValueError("Invalid Ordinary recovery input")
    proof = value["installation"]
    now = time.time()
    if (
        value["job_id"] != selected
        or not isinstance(value["engagement_id"], str)
        or not _UUID.fullmatch(value["engagement_id"])
        or not isinstance(value["origin"], str)
        or not isinstance(proof, dict)
        or set(proof) != {"key_id", "binding", "expires_at", "mac"}
        or not isinstance(proof["key_id"], str)
        or not _UUID.fullmatch(proof["key_id"])
        or not is_digest(proof["binding"])
        or not is_digest(proof["mac"])
        or type(proof["expires_at"]) is not int
        or not now < proof["expires_at"] <= now + 300
    ):
        raise ValueError("Invalid Ordinary recovery input")
    return Context(selected, value["engagement_id"], value["origin"], proof)
