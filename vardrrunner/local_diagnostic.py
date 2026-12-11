"""Target-free installation diagnostic with single-use, local-only approval."""

from __future__ import annotations

import hashlib
import os
import re
import signal
import stat
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from vardrrunner.authorization import codec

_INPUTS = Path("/run/vardr-diagnostic")
_STATE = Path("/home/runner/.vardrmap")
_PURPOSE = "local-diagnostic"
_ENVELOPE = "vardr.local-diagnostic-envelope/1"
_DOMAIN = b"VardrSec.LocalDiagnosticApproval.v1\0local-diagnostic\0"
_REQUEST = {"request_id", "engagement_id", "binding", "owner"}
_TRUST = {"issuer_id", "key_id", "public_key"}
_TTL_SECONDS = 120
_DOCUMENT_LIMIT = 4096
_UID = 10001
_OBSERVABLE_SECONDS = 20
_TEST_DIGEST = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def _request(value: dict) -> dict:
    request = codec.fields(value, _REQUEST)
    for key in ("request_id", "engagement_id"):
        text = request[key]
        codec.require(type(text) is str and str(UUID(text)) == text, "invalid_diagnostic_id")
    codec.require(
        type(request["binding"]) is str
        and re.fullmatch(r"[0-9a-f]{64}", request["binding"]) is not None,
        "invalid_diagnostic_binding",
    )
    codec.identifier(request["owner"])
    return request


def _seconds(now: datetime | None) -> int:
    value = datetime.now(timezone.utc) if now is None else now
    codec.require(value.utcoffset() is not None, "invalid_diagnostic_clock")
    return int(value.timestamp())


def sign_diagnostic(
    request: dict,
    issuer_id: str,
    key_id: str,
    private_key: bytes,
    *,
    now: datetime | None = None,
) -> dict:
    """Sign only the exact request and installation, under the diagnostic domain."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    issued_at = _seconds(now)
    payload = codec.encoded(
        {
            "issuer": {"id": codec.identifier(issuer_id), "key_id": codec.identifier(key_id)},
            "request": _request(request),
            "approved_at": issued_at,
            "expires_at": issued_at + _TTL_SECONDS,
        }
    )
    signature = Ed25519PrivateKey.from_private_bytes(private_key).sign(_DOMAIN + payload)
    return {
        "format": _ENVELOPE,
        "purpose": _PURPOSE,
        "payload": codec.b64(payload),
        "signature": codec.b64(signature),
    }


def verify_diagnostic(envelope: dict, expected: dict, *, now: datetime | None = None) -> dict:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    codec.fields(expected, _REQUEST | _TRUST)
    request = _request({key: expected[key] for key in _REQUEST})
    codec.fields(envelope, {"format", "purpose", "payload", "signature"})
    codec.require(
        envelope["format"] == _ENVELOPE and envelope["purpose"] == _PURPOSE,
        "invalid_diagnostic_purpose",
    )
    data = codec.unb64(envelope["payload"])
    payload = codec.fields(
        codec.decoded(data, _DOCUMENT_LIMIT), {"issuer", "request", "approved_at", "expires_at"}
    )
    codec.require(
        payload["request"] == request
        and payload["issuer"]
        == {
            "id": codec.identifier(expected["issuer_id"]),
            "key_id": codec.identifier(expected["key_id"]),
        },
        "diagnostic_approval_mismatch",
    )
    now_seconds = _seconds(now)
    approved = codec.integer(payload["approved_at"])
    expires = codec.integer(payload["expires_at"])
    codec.require(
        approved <= now_seconds < expires and expires - approved == _TTL_SECONDS,
        "diagnostic_approval_expired",
    )
    try:
        key = Ed25519PublicKey.from_public_bytes(codec.unb64(expected["public_key"]))
        key.verify(codec.unb64(envelope["signature"]), _DOMAIN + data)
    except (InvalidSignature, ValueError) as exc:
        raise codec.AuthorizationError("invalid_diagnostic_signature") from exc
    return request


@contextmanager
def _directory(name: str | Path, *, parent: int | None = None) -> Iterator[int]:
    descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def _read(parent: int, name: str) -> dict:
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(descriptor)
        codec.require(
            stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            "invalid_diagnostic_input",
        )
        data = handle.read(_DOCUMENT_LIMIT + 1)
    return codec.decoded(data, _DOCUMENT_LIMIT)


def _write(parent: int, name: str, data: bytes) -> None:
    descriptor = os.open(
        name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent
    )
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(descriptor)


@contextmanager
def _consume(state: Path, request_id: str, approval: dict) -> Iterator[int]:
    """An existing request directory is a durable hold, even with no result file."""
    with _directory(state) as root:
        try:
            os.mkdir("diagnostics", mode=0o700, dir_fd=root)
        except FileExistsError:
            pass
        os.fsync(root)
        with _directory("diagnostics", parent=root) as ledger:
            os.mkdir(request_id, mode=0o700, dir_fd=ledger)
            os.fsync(ledger)
            with _directory(request_id, parent=ledger) as attempt:
                _write(attempt, "approval.sha256", codec.digest(codec.encoded(approval)).encode())
                os.fsync(attempt)
                yield attempt


def _terminal(state: str, child_count: int, checks_completed: int = 0) -> dict:
    return {
        "state": state,
        "result": {
            "checks_completed": checks_completed,
            "child_processes_started": child_count,
            "child_processes_reaped": child_count,
        },
    }


def _terminate(pid: int) -> None:
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass


def _check(stopping: Callable[[], bool], running: Callable[[], None]) -> dict:
    if stopping():
        return _terminal("stopped", 0)
    child = os.fork()
    if child == 0:
        # This child performs one fixed check with no exec or network operation.
        try:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            if stopping():
                os._exit(3)
            time.sleep(_OBSERVABLE_SECONDS)
            os._exit(0 if hashlib.sha256(b"abc").hexdigest() == _TEST_DIGEST else 1)
        except BaseException:
            os._exit(2)
    reaped = False
    sent_stop = False
    try:
        running()
        while True:
            if stopping() and not sent_stop:
                _terminate(child)
                sent_stop = True
            pid, status = os.waitpid(child, os.WNOHANG)
            if pid == child:
                reaped = True
                break
            time.sleep(0.05)
        # This diagnostic permits only its one direct child, and PID 1 is responsible
        # for any orphans in the namespace. Anything else holds terminal publication.
        try:
            os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            pass
        else:
            raise codec.AuthorizationError("unexpected_diagnostic_children")
    finally:
        if not reaped:
            _terminate(child)
            os.waitpid(child, 0)
    code = os.waitstatus_to_exitcode(status)
    if sent_stop:
        return _terminal("stopped", 1, int(code == 0))
    if code == 0:
        return _terminal("completed", 1, 1)
    if code == 1:
        return _terminal("failed", 1)
    raise codec.AuthorizationError("diagnostic_outcome_uncertain")


def _line(value: dict) -> bytes:
    return codec.encoded(value) + b"\n"


def _emit(line: bytes) -> None:
    sys.stdout.buffer.write(line)
    sys.stdout.buffer.flush()


def main() -> int:
    if (
        sys.argv[1:]
        or sys.platform != "linux"
        or os.getpid() != 1
        or os.getppid() != 0
        or os.getresuid() != (_UID,) * 3
        or os.getresgid() != (_UID,) * 3
    ):
        return 1
    stopped = False

    def stop(_signum, _frame):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    try:
        with _directory(_INPUTS) as source:
            codec.require(
                bool(os.fstatvfs(source).f_flag & os.ST_RDONLY),
                "diagnostic_inputs_not_readonly",
            )
            expected = _read(source, "expected.json")
            approval = _read(source, "approval.json")
        request = verify_diagnostic(approval, expected)
        with _consume(_STATE, request["request_id"], approval) as attempt:
            result = _check(lambda: stopped, lambda: _emit(_line({"state": "running"})))
            terminal = _line(result)
            _write(attempt, "result.pending", terminal)
            os.rename("result.pending", "result.json", src_dir_fd=attempt, dst_dir_fd=attempt)
            os.fsync(attempt)
        _emit(terminal)
        return {"completed": 0, "stopped": 3, "failed": 1}[result["state"]]
    except (OSError, ValueError):
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
