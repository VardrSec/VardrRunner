"""Exact diagnostic approval and one-shot workload regressions."""

import os
import threading
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vardrrunner import local_diagnostic as diagnostic
from vardrrunner.authorization import codec

_NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)
_SEED = bytes(range(32))
_REQUIRES_FORK = pytest.mark.skipif(not hasattr(os, "fork"), reason="Linux worker boundary")


@pytest.fixture
def signed():
    request = {
        "request_id": str(uuid4()),
        "engagement_id": str(uuid4()),
        "binding": "ab" * 32,
        "owner": "local:fixture",
    }
    issuer = "test-issuer"
    key = "diagnostic-test"
    signed = diagnostic.sign_diagnostic(request, issuer, key, _SEED, now=_NOW)
    public = Ed25519PrivateKey.from_private_bytes(_SEED).public_key()
    expected = {
        **request,
        "issuer_id": issuer,
        "key_id": key,
        "public_key": codec.b64(public.public_bytes(Encoding.Raw, PublicFormat.Raw)),
    }
    return request, expected, signed


def test_only_diagnostic_domain_accepts_exact_unexpired_request(signed):
    request, expected, envelope = signed
    assert diagnostic.verify_diagnostic(envelope, expected, now=_NOW) == request
    anchor = codec.TrustAnchor(
        expected["issuer_id"],
        expected["key_id"],
        codec.unb64(expected["public_key"]),
        frozenset({"approval"}),
        frozenset({"map"}),
    )
    with pytest.raises(codec.AuthorizationError):
        codec.verify(envelope, (anchor,), "approval")
    with pytest.raises(codec.AuthorizationError):
        diagnostic.verify_diagnostic(codec.sign({"origin": "map"}, _SEED, "approval"), expected)
    with pytest.raises(codec.AuthorizationError, match="diagnostic_approval_expired"):
        diagnostic.verify_diagnostic(envelope, expected, now=_NOW + timedelta(seconds=120))
    with pytest.raises(codec.AuthorizationError, match="diagnostic_approval_expired"):
        diagnostic.verify_diagnostic(envelope, expected, now=_NOW - timedelta(seconds=1))


@pytest.mark.parametrize(
    ("field", "changed"),
    [
        ("request_id", "220cfdb6-c203-4875-9998-105ca2fe5975"),
        ("engagement_id", "220cfdb6-c203-4875-9998-105ca2fe5975"),
        ("binding", "c" * 64),
        ("owner", "local:other-owner"),
        ("issuer_id", "other-issuer"),
        ("key_id", "other-key"),
        ("public_key", codec.b64(bytes(32))),
        ("command", "arbitrary"),
    ],
)
def test_wrong_installation_owner_request_authority_or_extra_fields_refused(signed, field, changed):
    _, expected, envelope = signed
    with pytest.raises(codec.AuthorizationError):
        diagnostic.verify_diagnostic(envelope, {**expected, field: changed}, now=_NOW)


def test_tampering_signature_refused(signed):
    _, expected, envelope = signed
    with pytest.raises(codec.AuthorizationError, match="invalid_diagnostic_signature"):
        diagnostic.verify_diagnostic(
            {**envelope, "signature": codec.b64(bytes(64))}, expected, now=_NOW
        )


@_REQUIRES_FORK
def test_consumption_is_single_winner_and_retained_after_partial_failure(signed, tmp_path):
    request, _, envelope = signed
    key = request["request_id"]
    barrier = threading.Barrier(2)
    outcomes = []

    def consume():
        barrier.wait(timeout=5)
        try:
            with diagnostic._consume(tmp_path, key, envelope):
                outcomes.append("winner")
        except FileExistsError:
            outcomes.append("held")

    threads = [threading.Thread(target=consume) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)
    assert sorted(outcomes) == ["held", "winner"]
    retained = tmp_path / "diagnostics" / key
    assert (retained / "approval.sha256").read_text() == codec.digest(codec.encoded(envelope))
    assert not (retained / "result.json").exists()
    with pytest.raises(FileExistsError), diagnostic._consume(tmp_path, key, envelope):
        pytest.fail("partially completed approval replayed")


@_REQUIRES_FORK
@pytest.mark.parametrize(
    ("stop", "correct", "expected"),
    [(False, True, "completed"), (False, False, "failed"), (True, True, "stopped")],
)
def test_real_child_started_and_reaped_before_result(monkeypatch, stop, correct, expected):
    monkeypatch.setattr(diagnostic, "_OBSERVABLE_SECONDS", 0.08)
    if not correct:
        monkeypatch.setattr(diagnostic, "_TEST_DIGEST", "0" * 64)
    markers = []
    result = diagnostic._check(lambda: stop and bool(markers), lambda: markers.append("running"))
    assert markers == ["running"]
    assert result == {
        "state": expected,
        "result": {
            "checks_completed": int(expected == "completed"),
            "child_processes_started": 1,
            "child_processes_reaped": 1,
        },
    }
    with pytest.raises(ChildProcessError):
        os.waitpid(-1, os.WNOHANG)


def test_already_stopping_starts_no_child():
    result = diagnostic._check(lambda: True, lambda: pytest.fail("started child"))
    assert result == {
        "state": "stopped",
        "result": {
            "checks_completed": 0,
            "child_processes_started": 0,
            "child_processes_reaped": 0,
        },
    }


def test_entry_refuses_any_arguments_before_state_access(monkeypatch):
    monkeypatch.setattr(diagnostic.sys, "argv", ["local_diagnostic", "unexpected"])
    assert diagnostic.main() == 1
