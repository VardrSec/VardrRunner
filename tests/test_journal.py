"""Durable execution journal and manifest invariants."""

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest.mock import MagicMock, patch

import pytest
from rich.console import Console

from vardrrunner import manifests, ordinary_recovery
from vardrrunner.commands.jobs import execute_pending_jobs
from vardrrunner.journal import Journal, JournalError, Phase, normalize_backend_url


def _begin(store: Journal, job_id: str = "job-1"):
    return store.begin(
        job_id=job_id,
        backend_url="https://user:pass@example.com/api/?token=secret#fragment",
        engagement_id="eng-1",
        job_type="httpx",
        tool="httpx",
        target_source="scope",
        command_profile={"limit": 10, "api_key": "vmap_supersecret"},
    )


def test_begin_creates_versioned_wal_journal_and_sanitizes(tmp_path):
    path = tmp_path / "journal.sqlite3"
    store = Journal(path)
    record = _begin(store)

    assert record.phase == Phase.DISCOVERED
    assert record.backend_url == "https://example.com/api"
    assert record.command_profile == {"api_key": "***REDACTED***", "limit": 10}
    with closing(sqlite3.connect(path)) as con, con:
        assert con.execute("PRAGMA user_version").fetchone()[0] == 1
        assert con.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_active_job_is_unique_under_concurrency(tmp_path):
    store = Journal(tmp_path / "journal.sqlite3")
    with ThreadPoolExecutor(max_workers=4) as pool:
        records = list(pool.map(lambda _: _begin(store), range(8)))
    assert len({record.run_id for record in records}) == 1


def test_transition_rejects_skips_and_terminal_rewrites(tmp_path):
    store = Journal(tmp_path / "journal.sqlite3")
    record = _begin(store)
    with pytest.raises(JournalError, match="invalid journal transition"):
        store.transition(record.run_id, Phase.EXECUTING)
    store.finish(record.run_id, Phase.FAILED, status="failed")
    with pytest.raises(JournalError, match="terminal journal run"):
        store.transition(record.run_id, Phase.DONE)


def test_artifact_hash_and_terminal_manifest_are_durable(tmp_path):
    store = Journal(tmp_path / "journal.sqlite3")
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    artifact = run_dir / "httpx.jsonl"
    artifact.write_text('{"url":"https://example.com"}\n')
    record = _begin(store)
    store.transition(record.run_id, Phase.VALIDATING)
    store.transition(record.run_id, Phase.TARGETS_RESOLVED, target_count=1)
    store.transition(record.run_id, Phase.CLAIMING)
    store.transition(record.run_id, Phase.CLAIMED)
    store.transition(record.run_id, Phase.EXECUTING, run_dir=str(run_dir), pid=123)
    attached = store.attach_artifact(record.run_id, artifact)
    assert attached.artifact_sha256 == manifests.artifact_digest(artifact)[0]
    store.transition(record.run_id, Phase.UPLOADING, upload_state="in_progress")
    store.transition(record.run_id, Phase.FINALIZING, upload_state="succeeded")
    done = store.finish(record.run_id, Phase.DONE, status="done")

    manifest = json.loads((run_dir / "manifest.json").read_text())
    assert done.manifest_path == str(run_dir / "manifest.json")
    assert manifest["manifest_schema_version"] == 1
    assert manifest["artifact_sha256"] == attached.artifact_sha256
    assert "backend_url" not in manifest


_ORDINARY_RECOVERY = {
    "job_id": "job-1",
    "engagement_id": "eng-1",
    "origin": "https://example.invalid/api",
    "installation_binding": "a" * 64,
    "association_sha256": "b" * 64,
}


def _ordinary_recovery_run(store, job_id="job-1", *, profile=None, claim=True):
    record = store.begin(
        job_id=job_id,
        engagement_id=_ORDINARY_RECOVERY["engagement_id"],
        backend_url=_ORDINARY_RECOVERY["origin"],
        job_type="httpx",
        tool="httpx",
        target_source="scope",
        command_profile={"controlled": True} if profile is None else profile,
    )
    if claim:
        for phase in (Phase.VALIDATING, Phase.TARGETS_RESOLVED, Phase.CLAIMING):
            record = store.transition(record.run_id, phase)
    return record


def test_ordinary_recovery_association_is_immutable_and_retained_after_failed_upload(
    tmp_path,
):
    path = tmp_path / "journal.sqlite3"
    store = Journal(path)
    record = _ordinary_recovery_run(store)
    with closing(sqlite3.connect(path)) as con:
        assert (
            con.execute("SELECT 1 FROM sqlite_schema WHERE name = 'ordinary_recovery'").fetchone()
            is None
        )

    store.record_ordinary_recovery(record.run_id, **_ORDINARY_RECOVERY)
    store.record_ordinary_recovery(record.run_id, **_ORDINARY_RECOVERY)
    assert store.get(record.run_id) == record
    for changed in (
        {"installation_binding": "c" * 64},
        {"association_sha256": "d" * 64},
    ):
        with pytest.raises(JournalError, match="association conflict"):
            store.record_ordinary_recovery(record.run_id, **(_ORDINARY_RECOVERY | changed))

    other = _ordinary_recovery_run(store, "job-2")
    with pytest.raises(JournalError, match="association conflict"):
        store.record_ordinary_recovery(other.run_id, **(_ORDINARY_RECOVERY | {"job_id": "job-2"}))
    store.transition(record.run_id, Phase.CLAIMED)
    store.record_ordinary_recovery(record.run_id, **_ORDINARY_RECOVERY)
    store.transition(record.run_id, Phase.EXECUTING)
    store.transition(record.run_id, Phase.ARTIFACT_READY)
    store.transition(record.run_id, Phase.UPLOADING, upload_state="in_progress")
    store.transition(record.run_id, Phase.FINALIZING, upload_state="failed")
    store.finish(record.run_id, Phase.FAILED, status="failed")

    with pytest.raises(JournalError, match="claiming or claimed"):
        store.record_ordinary_recovery(record.run_id, **_ORDINARY_RECOVERY)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as con:
        assert con.execute("PRAGMA user_version").fetchone() == (1,)
        assert con.execute(
            """SELECT runs.run_id, runs.phase, runs.upload_state, runs.pid,
                      ordinary_recovery.installation_binding, ordinary_recovery.association_sha256
               FROM runs JOIN ordinary_recovery USING (run_id)"""
        ).fetchall() == [(record.run_id, "failed", "failed", None, "a" * 64, "b" * 64)]


@pytest.mark.parametrize(
    "changed",
    [
        {"run_id": "0" * 32},
        {"job_id": "sibling"},
        {"engagement_id": "sibling"},
        {"origin": "https://other.invalid/api"},
        {"installation_binding": "A" * 64},
        {"association_sha256": "invalid"},
    ],
)
def test_ordinary_recovery_refuses_mismatched_or_malformed_identity(tmp_path, changed):
    path = tmp_path / "journal.sqlite3"
    store = Journal(path)
    record = _ordinary_recovery_run(store)
    with pytest.raises(JournalError, match="ordinary recovery"):
        store.record_ordinary_recovery(
            **({"run_id": record.run_id, **_ORDINARY_RECOVERY} | changed)
        )
    with closing(sqlite3.connect(path)) as con:
        assert (
            con.execute("SELECT 1 FROM sqlite_schema WHERE name = 'ordinary_recovery'").fetchone()
            is None
        )


def test_ordinary_recovery_requires_controlled_nonmanaged_claim(tmp_path):
    store = Journal(tmp_path / "journal.sqlite3")
    for index, profile in enumerate(({}, {"controlled": True, "managed_profile": "fixture"})):
        job_id = f"job-{index}"
        record = _ordinary_recovery_run(store, job_id, profile=profile)
        with pytest.raises(JournalError, match="Ordinary controlled"):
            store.record_ordinary_recovery(
                record.run_id, **(_ORDINARY_RECOVERY | {"job_id": job_id})
            )
    record = _ordinary_recovery_run(store, "job-3", claim=False)
    with pytest.raises(JournalError, match="claiming or claimed"):
        store.record_ordinary_recovery(record.run_id, **(_ORDINARY_RECOVERY | {"job_id": "job-3"}))


def test_plain_claim_tracks_only_the_confirmed_request_and_survives_restart(tmp_path):
    path = tmp_path / "journal.sqlite3"
    store = Journal(path)
    run = _ordinary_recovery_run(store, profile={})
    request = ordinary_recovery.request_id(run.job_id)
    nonce = "c2" * 32
    digest = ordinary_recovery.claim_digest(
        request, run.job_id, run.engagement_id, run.backend_url, "a" * 64, run.run_id, nonce
    )
    args = {
        **_ORDINARY_RECOVERY,
        "request_id": request,
        "plain_claim": True,
        "claim_nonce": nonce,
        "association_sha256": digest,
    }
    with pytest.raises(JournalError, match="successful original claim"):
        store.record_ordinary_recovery(run.run_id, **args)
    store.mark_claim_token_required(run.run_id)
    store.transition(run.run_id, Phase.CLAIMED, claimed_at=run.started_at)
    with pytest.raises(JournalError, match="request identity mismatch"):
        store.record_ordinary_recovery(
            run.run_id,
            **(args | {"request_id": ordinary_recovery.request_id("sibling")}),
        )
    store.record_ordinary_recovery(run.run_id, **args)
    restarted = Journal(path)
    restarted.record_ordinary_recovery(run.run_id, **args)
    with pytest.raises(JournalError, match="witness"):
        restarted.record_ordinary_recovery(
            run.run_id, **(args | {"installation_binding": "d" * 64})
        )
    evidence = restarted.get(run.run_id).command_profile["ordinary_evidence"]
    assert evidence == {
        "request_id": request,
        "installation_binding": "a" * 64,
        "association_sha256": digest,
    }
    with closing(sqlite3.connect(path)) as con:
        assert con.execute("SELECT run_id FROM runs").fetchall() == [(run.run_id,)]
        assert con.execute("SELECT run_id FROM ordinary_recovery").fetchall() == [(run.run_id,)]


def test_delayed_claim_witness_is_private_immutable_and_never_reissued(tmp_path):
    path = tmp_path / "journal.sqlite3"
    store = Journal(path)
    run = _ordinary_recovery_run(store, profile={})
    store.mark_claim_token_required(run.run_id)
    store.transition(run.run_id, Phase.CLAIMED, claimed_at=run.started_at)
    req = ordinary_recovery.request_id(run.job_id)
    nonce = "c1" * 32
    digest = ordinary_recovery.claim_digest(
        req, run.job_id, run.engagement_id, run.backend_url, "a" * 64, run.run_id, nonce
    )
    args = _ORDINARY_RECOVERY | {
        "request_id": req,
        "association_sha256": digest,
        "plain_claim": True,
    }
    with pytest.raises(JournalError, match="witness"):
        store.record_ordinary_recovery(run.run_id, **args, claim_nonce="f" * 64)
    store.record_ordinary_recovery(run.run_id, **args, claim_nonce=nonce)
    restarted = Journal(path)
    restarted.record_ordinary_recovery(run.run_id, **args, claim_nonce=nonce)
    record = restarted.get(run.run_id)
    assert record.command_profile["ordinary_evidence_verification"] == "local-journal-v1"
    assert nonce not in repr(record)
    with pytest.raises(JournalError, match="witness"):
        restarted.record_ordinary_recovery(run.run_id, **args)
    with closing(sqlite3.connect(path)) as con, con:
        assert con.execute("SELECT run_id,nonce FROM ordinary_claim_witness").fetchall() == [
            (run.run_id, nonce)
        ]
        con.execute("DELETE FROM ordinary_claim_witness WHERE run_id=?", (run.run_id,))
    with pytest.raises(JournalError, match="witness conflict"):
        restarted.record_ordinary_recovery(run.run_id, **args, claim_nonce=nonce)
    with closing(sqlite3.connect(path)) as con:
        assert con.execute("SELECT COUNT(*) FROM ordinary_claim_witness").fetchone() == (0,)


def test_stop_witness_remains_separate_from_map_ack_and_execution_fence(tmp_path):
    path = tmp_path / "journal.sqlite3"
    store = Journal(path)
    run = _ordinary_recovery_run(store)
    store.transition(run.run_id, Phase.CLAIMED, claimed_at=run.started_at)
    store.transition(run.run_id, Phase.EXECUTING, pid=81)
    with pytest.raises(JournalError, match="observation mismatch"):
        store.acknowledge_ordinary_stop(run.run_id, outcome="cancelled")
    store.record_ordinary_stop(run.run_id, outcome="cancelled", reason="remote_stop_requested")
    restarted = Journal(path)
    assert restarted.get(run.run_id).command_profile["ordinary_stop"] == {
        "reason": "remote_stop_requested",
        "outcome": "cancelled",
        "acknowledged": False,
    }
    with pytest.raises(JournalError, match="observation mismatch"):
        restarted.acknowledge_ordinary_stop(run.run_id, outcome="failed")
    restarted.acknowledge_ordinary_stop(run.run_id, outcome="cancelled")
    assert restarted.get(run.run_id).command_profile["ordinary_stop"]["acknowledged"] is True
    assert restarted.get(run.run_id).phase == Phase.EXECUTING
    assert restarted.get(run.run_id).pid == 81


def test_atomic_json_redacts_and_leaves_no_temp_file(tmp_path):
    output = tmp_path / "audit.json"
    manifests.write_atomic_json(output, {"token": "secret", "value": "vmap_abcdefghi"})
    assert json.loads(output.read_text()) == {
        "token": "***REDACTED***",
        "value": "***REDACTED***",
    }
    assert list(tmp_path.glob("*.tmp")) == []


def test_newer_or_corrupt_schema_fails_closed(tmp_path):
    newer = tmp_path / "newer.sqlite3"
    with closing(sqlite3.connect(newer)) as con, con:
        con.execute("PRAGMA user_version = 999")
    with pytest.raises(JournalError, match="newer than supported"):
        Journal(newer)

    corrupt = tmp_path / "corrupt.sqlite3"
    corrupt.write_bytes(b"not sqlite")
    with pytest.raises(JournalError, match="cannot open execution journal"):
        Journal(corrupt)


def test_normalize_backend_url_handles_plain_urls():
    assert normalize_backend_url("https://example.com/") == "https://example.com"
    assert normalize_backend_url("https://example.com:8443/api") == "https://example.com:8443/api"


def test_query_limits_since_and_invalid_inputs(tmp_path):
    store = Journal(tmp_path / "journal.sqlite3")
    first = _begin(store, "job-a")
    store.finish(first.run_id, Phase.SKIPPED, status="skipped")
    second = _begin(store, "job-b")
    assert store.list(since=second.started_at, limit=50)
    assert len(store.list(limit=1)) == 1
    assert store.active_for_job("missing") is None
    assert store.get("missing") is None
    with pytest.raises(JournalError, match="unknown run"):
        store.transition("missing", Phase.DONE)
    with pytest.raises(JournalError, match="unsupported journal field"):
        store.transition(second.run_id, Phase.VALIDATING, bad_field=True)
    with pytest.raises(JournalError, match="is not terminal"):
        store.finish(second.run_id, Phase.EXECUTING, status="active")


def test_engagement_filter_is_exact_parameterized_and_precedes_limit(tmp_path):
    store = Journal(tmp_path / "journal.sqlite3")
    records = []
    engagements = [
        "workspace-a",
        "other",
        "workspace-a",
        "",
        " work ",
        "x' OR 1=1 --",
        "%",
    ]
    for index, engagement in enumerate(engagements):
        with patch(
            "vardrrunner.journal.utc_now",
            return_value=f"2026-01-01T00:00:0{index}+00:00",
        ):
            records.append(
                store.begin(
                    job_id=f"synthetic-{index}",
                    backend_url="",
                    engagement_id=engagement,
                    job_type="httpx",
                    tool="httpx",
                    target_source="explicit",
                )
            )
    assert store.list(engagement_id="workspace-a", limit=1) == [records[2]]
    assert store.list(engagement_id="workspace-a", since=records[2].started_at) == [records[2]]
    assert store.list(engagement_id="workspace-a", since=records[3].started_at) == []
    assert len(store.list()) == len(records)
    for index in range(3, len(records)):
        assert store.list(engagement_id=engagements[index]) == [records[index]]
    for missing in ("workspace", "WORKSPACE-A", "workspace-%", "missing"):
        assert store.list(engagement_id=missing) == []


def test_invalid_json_in_record_is_rejected(tmp_path):
    path = tmp_path / "journal.sqlite3"
    store = Journal(path)
    record = _begin(store)
    with closing(sqlite3.connect(path)) as con, con:
        con.execute(
            "UPDATE runs SET command_profile = 'not json' WHERE run_id = ?",
            (record.run_id,),
        )
    with pytest.raises(JournalError, match="invalid JSON"):
        store.get(record.run_id)


def test_job_lifecycle_writes_done_record_and_manifest(installed_queue_guard, tmp_path):
    store = Journal(tmp_path / "journal.sqlite3")
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    output = run_dir / "httpx.jsonl"
    output.write_text('{"url":"https://example.com"}\n')
    job = {
        "id": "job-integrated",
        "engagement_id": "eng-1",
        "tool_type": "httpx",
        "target_source": "scope",
        "config": {"limit": 5, "authorization": "must-not-persist"},
    }
    client = MagicMock(base="https://api.example.com")
    client.pending_jobs.return_value = [job]
    client.scope.return_value = {"in": [{"value": "example.com"}], "out": []}
    client.import_file.return_value = {"import_record": {"imported_count": 1}}
    with (
        patch("vardrrunner.commands.jobs.runner.tool_available", return_value=True),
        patch("vardrrunner.commands.jobs._make_run_dir", return_value=run_dir),
        patch("vardrrunner.commands.jobs.runner.run_httpx"),
    ):
        execute_pending_jobs(
            client,
            Console(),
            journal_store=store,
            backend_url="https://api.example.com",
        )
    records = store.list()
    assert len(records) == 1
    assert records[0].phase == Phase.DONE
    assert records[0].command_profile == {"limit": 5}
    assert (run_dir / "manifest.json").exists()


def test_unavailable_journal_prevents_claim(installed_queue_guard, tmp_path):
    job = {
        "id": "job-no-journal",
        "engagement_id": "eng-1",
        "tool_type": "httpx",
        "target_source": "scope",
        "config": {},
    }
    client = MagicMock(base="https://api.example.com")
    client.pending_jobs.return_value = [job]
    broken = MagicMock()
    broken.begin.side_effect = JournalError("disk unavailable")
    with pytest.raises(JournalError, match="disk unavailable"):
        execute_pending_jobs(client, Console(), journal_store=broken)
    client.claim_job.assert_not_called()
