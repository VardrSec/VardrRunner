"""Read optional evidence association metadata for an already selected Ordinary job."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import time
from dataclasses import dataclass
from uuid import NAMESPACE_URL, uuid5

PROOF_PATH = "/inputs/ordinary-recovery.json"
CLAIM_EVIDENCE_PATH = "/run/vardr-evidence/ordinary.json"
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


def request_id(job_id: str) -> str:
    return str(uuid5(NAMESPACE_URL, f"urn:vardrmap:job-run-request:{job_id}"))


def is_digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def claim_digest(request, job, engagement, origin, binding, run, nonce):
    fields = [
        "vardrsec-ordinary-claim-evidence-v1",
        request,
        job,
        engagement,
        origin,
        binding,
        run,
        nonce,
    ]
    return hashlib.sha256(
        json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    ).hexdigest()


@dataclass(frozen=True)
class InstallationHint:
    binding: str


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
    return _read_proof(PROOF_PATH, selected)


def load_claim_evidence(job, selected, origin):
    """Read a public installation hint for a separately authorized single-job claim."""
    if (
        not isinstance(selected, str)
        or not _UUID.fullmatch(selected)
        or job.get("id") != selected
        or job.get("authorization_contract_required")
        or job.get("managed_approval_id")
        or not hasattr(os, "O_NOFOLLOW")
    ):
        return None
    try:
        value = _read_file(CLAIM_EVIDENCE_PATH)
    except (OSError, ValueError, RecursionError):
        return None
    if (
        isinstance(value, dict)
        and set(value) == {"job_id", "origin", "installation_hint"}
        and value["job_id"] == selected
        and value["origin"] == origin
        and is_digest(value["installation_hint"])
    ):
        return InstallationHint(value["installation_hint"])
    return None


def _read_proof(path, selected):
    return _proof(_read_file(path), selected)


def _read_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 4096:
            raise ValueError("Invalid Ordinary recovery input")
        raw = source.read(4097)
    if len(raw) > 4096:
        raise ValueError("Oversized Ordinary recovery input")

    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("Duplicate evidence field")
        return result

    return json.loads(raw, object_pairs_hook=unique)


def _proof(value, selected):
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
