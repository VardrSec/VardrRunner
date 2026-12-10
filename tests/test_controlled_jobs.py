"""Cancellation at real journal/upload boundaries; legacy behavior stays separate."""

import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import requests
from rich.console import Console

from vardrrunner import api, configs, controlled_jobs, execution_control, resources
from vardrrunner.commands import jobs
from vardrrunner.journal import Journal, Phase


@pytest.fixture
def scenario(tmp_path, monkeypatch):
    client = Mock(spec=api.VardrMapClient)
    client.base = "http://localhost"

    def claim(job_id, runner_id):
        return {
            "warnings": [],
            "execution_control": {
                "job_id": job_id,
                "runner_id": runner_id,
                "origin": client.base,
                "token": "synthetic-fixture-capability-" * 2,
                "lease_seconds": 10,
            },
        }

    client.claim_controlled.side_effect = claim

    def contact(job_id, payload, **kw):
        if kw.get("finish"):
            return {"state": payload["outcome"]}
        return {
            "job_id": job_id,
            "runner_id": payload["runner_id"],
            "origin": client.base,
            "action": "continue",
            "lease_seconds": 10,
        }

    client.execution_control.side_effect = contact
    store = Journal(tmp_path / "journal.db")
    job = {
        "id": "job-one",
        "engagement_id": "eng-one",
        "tool_type": "httpx",
        "target_source": "scope",
        "config": {},
    }
    handler = Mock()
    handler.tool = "httpx"
    handler.parse_config.return_value = configs.HttpxConfig.from_dict({})
    handler.resolve_targets.return_value = ["http://127.0.0.1"]
    handler.running_label.return_value = "synthetic fixture"
    output = tmp_path / "partial.jsonl"
    output.write_text('{"synthetic":true}\n')
    handler.execute.return_value = output
    handler.completion_error.return_value = None
    monkeypatch.setitem(jobs.handlers.REGISTRY, "httpx", handler)
    monkeypatch.setattr(jobs.runner, "tool_available", lambda _: True)
    monkeypatch.setattr(jobs, "_make_run_dir", lambda: tmp_path)
    monkeypatch.setattr(resources, "ensure_free_space", lambda *_: None)
    monkeypatch.setattr(execution_control, "available", lambda: True)
    return client, store, job, handler, output


def execute(scenario):
    client, store, job, _, _ = scenario
    jobs._execute_one(
        client,
        Console(quiet=True),
        job,
        True,
        journal_store=store,
        backend_url=client.base,
        controlled=True,
    )


def test_late_stop_preserves_finalizing_upload_and_artifact(installed_queue_guard, scenario):
    client, store, _, handler, output = scenario

    def upload(*_, **__):
        record = store.unfinished()[0]
        assert record.phase == Phase.UPLOADING
        store.request_stop(record.run_id)
        return "uploaded before local stop"

    handler.upload.side_effect = upload
    execute(scenario)
    record = store.list()[0]
    assert record.phase == Phase.INTERRUPTED
    assert record.status == "cancelled"
    assert record.command_profile["ordinary_stop"]["acknowledged"] is True
    assert record.upload_state == "succeeded"
    assert record.artifact_path == str(output)
    assert record.artifact_sha256
    calls = [call for call in client.execution_control.call_args_list if call.kwargs.get("finish")]
    assert [call.args[1]["outcome"] for call in calls] == ["cancelled"]


def test_controlled_claim_passes_upload_capability_to_active_job(installed_queue_guard, scenario):
    client, _, _, _, _ = scenario
    claim = client.claim_controlled.side_effect
    client.claim_controlled.side_effect = lambda job_id, runner_id, **kwargs: {
        **claim(job_id, runner_id),
        "upload_token": "a" * 43,
    }
    execute(scenario)
    client.bind_job_upload_token.assert_called_once_with("job-one", "a" * 43)


def test_uncertain_stop_retains_observers_durable_pid(installed_queue_guard, scenario):
    _, store, _, handler, output = scenario

    def fail(*_):
        record = store.unfinished()[0]
        store.transition(record.run_id, Phase.EXECUTING, pid=987654)
        raise execution_control.ExecutionStopped("kill_unconfirmed", False)

    handler.execute.side_effect = fail
    execute(scenario)
    record = store.unfinished()[0]
    assert record.phase == Phase.EXECUTING
    assert record.pid == 987654
    assert record.status == "uncertain"
    assert "ordinary_stop" not in record.command_profile
    assert output.exists()
    handler.upload.assert_not_called()


def test_missing_control_capability_never_falls_back(installed_queue_guard, scenario):
    client, _, _, handler, _ = scenario
    client.claim_controlled.side_effect = None
    client.claim_controlled.return_value = {"status": "running"}
    execute(scenario)
    handler.execute.assert_not_called()
    client.claim_job.assert_not_called()


@pytest.mark.parametrize("receipt", [None, {"state": "failed"}, {"state": "cancelled", "other": 1}])
def test_unacknowledged_stop_keeps_local_fence(installed_queue_guard, scenario, receipt):
    client, store, _, handler, _ = scenario

    def stop(*_, **__):
        record = store.unfinished()[0]
        store.transition(record.run_id, Phase.EXECUTING, pid=987654)
        raise execution_control.ExecutionStopped("local_emergency_stop", True)

    handler.execute.side_effect = stop
    contact = client.execution_control.side_effect

    def respond(job_id, payload, **kwargs):
        if not kwargs.get("finish"):
            return contact(job_id, payload, **kwargs)
        record = store.unfinished()[0]
        assert record.command_profile["ordinary_stop"] == {
            "outcome": "cancelled",
            "reason": "local_emergency_stop",
            "acknowledged": False,
        }
        if receipt is None:
            raise OSError("unreachable")
        return receipt

    client.execution_control.side_effect = respond
    execute(scenario)
    record = store.unfinished()[0]
    assert record.status == "cancelled"
    assert record.command_profile["ordinary_stop"]["acknowledged"] is False
    calls = [call for call in client.execution_control.call_args_list if call.kwargs.get("finish")]
    assert len(calls) == 1


def test_expired_preparation_does_not_start_tool(scenario):
    client, _, _, handler, _ = scenario
    original = client.claim_controlled.side_effect

    def claim(*args):
        result = original(*args)
        return result

    client.claim_controlled.side_effect = claim
    # A known deadline expires while secret/private-file preparation is in
    # progress. The subprocess launch boundary checks again before any spawn.
    control = execution_control.Control(
        lambda: {}, {}, 0, started=time.monotonic(), local_stop=lambda: False
    )
    with execution_control.controlled(control):
        with pytest.raises(execution_control.ExecutionStopped):
            jobs.runner._run_tool(["never-launch"], None, "fixture", 5)


def test_cross_job_finalization_refused():
    client = Mock(base="http://localhost")
    owned = controlled_jobs.OwnedClient(client)
    owned.payload = {"token": "fixture"}
    owned.binding = {"job_id": "one"}
    with pytest.raises(ValueError, match="cross-job"):
        owned.complete_job("two", "done")
    client.execution_control.assert_not_called()


def test_timeout_is_failed_not_operator_cancelled(installed_queue_guard, scenario):
    _, store, _, handler, _ = scenario
    handler.execute.side_effect = execution_control.ExecutionStopped("tool_timeout", True)
    execute(scenario)
    assert store.list()[0].status == "failed"
    assert store.list()[0].phase == Phase.FAILED
    assert store.list()[0].failure_category == "tool_timeout"


def test_unsupported_platform_refuses_before_claim(installed_queue_guard, scenario, monkeypatch):
    client, _, _, handler, _ = scenario
    monkeypatch.setattr(execution_control, "available", lambda: False)
    execute(scenario)
    handler.execute.assert_not_called()
    client.claim_controlled.assert_not_called()


@pytest.mark.parametrize("reserved", [True, False, None])
def test_budgeted_claim_requires_explicit_reservation_receipt(scenario, reserved):
    client, _, _, _, _ = scenario
    original = client.claim_controlled.side_effect

    def claim(job_id, runner_id, **kwargs):
        assert kwargs == {"concurrency_budget": True}
        result = original(job_id, runner_id)
        result["execution_control"]["capacity_reserved"] = reserved
        return result

    client.claim_controlled.side_effect = claim
    owned = controlled_jobs.OwnedClient(client, concurrency_budget=True)
    if reserved is True:
        assert owned.claim_job("job-one")["execution_control"]["capacity_reserved"] is True
    else:
        with pytest.raises(ValueError, match="no legacy fallback"):
            owned.claim_job("job-one")


def test_ordinary_recovery_refuses_unavailable_process_ownership_before_connecting(
    installed_queue_guard, monkeypatch
):
    monkeypatch.setattr(execution_control, "available", lambda: False)
    heartbeat = Mock(side_effect=AssertionError("must refuse before connecting"))
    monkeypatch.setattr(jobs, "send_heartbeat", heartbeat)

    with pytest.raises(jobs.typer.Exit) as error:
        jobs.run_jobs(controlled=True, request_ordinary_recovery=True)

    assert error.value.exit_code == 2
    heartbeat.assert_not_called()


def test_budget_requires_controlled_before_connecting(installed_queue_guard, monkeypatch):
    import typer

    heartbeat = Mock()
    monkeypatch.setattr(jobs, "send_heartbeat", heartbeat)
    with pytest.raises(typer.Exit):
        jobs.run_jobs(concurrency_budget=True)
    heartbeat.assert_not_called()


@pytest.mark.parametrize(
    "response_status, expected", [(422, "failed"), (503, "unknown"), (None, "unknown")]
)
def test_upload_observation_survives_backend_failure(
    installed_queue_guard, scenario, response_status, expected
):
    client, store, _, handler, output = scenario
    response = requests.Response()
    response.status_code = response_status
    handler.upload.side_effect = (
        requests.Timeout() if response_status is None else requests.HTTPError(response=response)
    )
    contact = client.execution_control.side_effect

    def respond(job_id, payload, **kwargs):
        if kwargs.get("finish"):
            raise OSError("backend unavailable")
        return contact(job_id, payload, **kwargs)

    client.execution_control.side_effect = respond
    with pytest.raises(OSError):
        execute(scenario)
    record = store.unfinished()[0]
    assert record.upload_state == expected
    assert record.artifact_path == str(output)
    assert record.artifact_sha256
    handler.upload.assert_called_once()
    handler.execute.assert_called_once()


@pytest.mark.parametrize(
    "kind",
    ["valid", "wrong-request", "wrong-digest", "wrong-nonce", "missing-nonce", "extra-field"],
)
def test_plain_claim_retains_only_exact_ack_before_execution(scenario, monkeypatch, kind):
    client, store, job, handler, output = scenario
    job["id"] = "acef227e-439c-47f4-a583-479fb7e32575"
    job["engagement_id"] = "855ef184-7a62-42bb-9eaa-aae746898aba"
    binding = "a" * 64
    nonce = "d" * 64
    request = api.ordinary_request_id(job["id"])
    selected = jobs.ordinary_recovery.InstallationHint(binding)
    confirm = Mock()
    monkeypatch.setattr(jobs, "_confirm", confirm)
    monkeypatch.setattr(
        jobs.egress_context, "require", lambda *_: SimpleNamespace(job_id=job["id"])
    )
    monkeypatch.setattr(jobs.ordinary_recovery, "load_claim_evidence", lambda *_: selected)

    def claim(job_id, *, ordinary_evidence):
        confirm.assert_called_once()
        record = store.unfinished()[0]
        assert record.phase == Phase.CLAIMING
        assert ordinary_evidence == {
            "request_id": request,
            "run_id": record.run_id,
            "engagement_id": job["engagement_id"],
            "installation_hint": binding,
        }
        digest = jobs.ordinary_recovery.claim_digest(
            request, job_id, job["engagement_id"], client.base, binding, record.run_id, nonce
        )
        receipt = {
            "request_id": api.ordinary_request_id("other") if kind == "wrong-request" else request,
            "job_id": job_id,
            "engagement_id": job["engagement_id"],
            "binding": binding,
            "run_id": record.run_id,
            "association_sha256": "c" * 64 if kind == "wrong-digest" else digest,
        }
        if kind != "missing-nonce":
            receipt["claim_nonce"] = nonce.upper() if kind == "wrong-nonce" else nonce
        if kind == "extra-field":
            receipt["installation"] = {"binding": binding}
        client.expected_digest = digest
        return {"upload_token": "b" * 43, "ordinary_claim_evidence": receipt}

    def observe(*_, **__):
        profile = store.unfinished()[0].command_profile
        evidence = profile.get("ordinary_evidence")
        if kind == "valid":
            assert evidence == {
                "request_id": request,
                "installation_binding": binding,
                "association_sha256": client.expected_digest,
            }
            assert nonce not in repr(profile)
        else:
            assert evidence is None
        return output

    client.claim_job.side_effect = claim
    handler.execute.side_effect = observe
    jobs._execute_one(
        client, Console(quiet=True), job, False, journal_store=store, backend_url=client.base
    )
    client.claim_job.assert_called_once()
    handler.execute.assert_called_once()
    assert store.list()[0].status == "done"


@pytest.mark.parametrize(
    "kind",
    ["negotiated", "legacy", "wrong-echo", "null-echo", "mixed", "tampered", "wrong-digest"],
)
def test_controlled_association_retains_only_supported_exact_receipts(scenario, kind):
    client, journal, job, _, _ = scenario
    owned = controlled_jobs.OwnedClient(client)
    owned.claim_job(job["id"])
    context = SimpleNamespace(installation={"binding": "1" * 64})
    run = journal.begin(
        job_id=job["id"],
        backend_url=client.base,
        engagement_id=job["engagement_id"],
        job_type="httpx",
        tool="httpx",
        target_source="scope",
        command_profile={"controlled": True},
    )
    for phase in (Phase.VALIDATING, Phase.TARGETS_RESOLVED, Phase.CLAIMING):
        run = journal.transition(run.run_id, phase)
    receipt = {
        "job_id": job["id"],
        "engagement_id": job["engagement_id"],
        "binding": context.installation["binding"],
        "run_id": run.run_id,
        "association_sha256": "3" * 64,
    }
    request_id = api.ordinary_request_id(job["id"])
    if kind == "negotiated":
        receipt["request_id"] = request_id
    elif kind == "wrong-echo":
        receipt["request_id"] = api.ordinary_request_id("other")
    elif kind == "null-echo":
        receipt["request_id"] = None
    elif kind == "mixed":
        receipt["claim_nonce"] = "4" * 64
    elif kind == "tampered":
        receipt["binding"] = "5" * 64
    elif kind == "wrong-digest":
        receipt["association_sha256"] = "z" * 64
    client.associate_ordinary_recovery.return_value = receipt
    if kind in ("negotiated", "legacy"):
        owned.associate_ordinary_recovery(run, context, journal)
        assert Journal.read_existing_ordinary_recovery(journal.path, run.run_id) == (
            "1" * 64,
            "3" * 64,
        )
        profile = journal.get(run.run_id).command_profile
        if kind == "legacy":
            assert profile == {"controlled": True}
        else:
            assert profile["ordinary_evidence"] == {
                "request_id": request_id,
                "installation_binding": "1" * 64,
                "association_sha256": "3" * 64,
            }
    else:
        with pytest.raises(ValueError, match="different Ordinary evidence"):
            owned.associate_ordinary_recovery(run, context, journal)
        assert Journal.read_existing_ordinary_recovery(journal.path, run.run_id) is None
        assert journal.get(run.run_id).command_profile == {"controlled": True}
    client.associate_ordinary_recovery.assert_called_once()
