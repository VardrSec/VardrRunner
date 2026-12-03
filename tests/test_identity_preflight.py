import dataclasses
import json
from unittest.mock import MagicMock, patch

import pytest

from tests.test_recovery import _run_at
from vardrrunner import config as runner_config
from vardrrunner import configs, handlers, runner
from vardrrunner.journal import Journal, Phase
from vardrrunner.recovery import reconcile

ENGAGEMENT = "eng-1"


@pytest.fixture(autouse=True)
def approved_references():
    """The operator approved both identities' references for this engagement."""
    for name in ("OWNER_TOKEN", "READER_TOKEN"):
        runner_config.approve_credential(ENGAGEMENT, "https://api.test", "env", name)


def cfg():
    return dataclasses.replace(_unbound_cfg(), engagement_id=ENGAGEMENT)


def _unbound_cfg():
    return configs.VardrGateConfig.from_dict(
        {
            "test_case": {
                "id": "session",
                "request": {"method": "GET", "url": "https://api.test/resource"},
                "identities": [
                    {
                        "id": "owner",
                        "credential": {"type": "bearer", "value_env": "OWNER_TOKEN"},
                        "preflight": {
                            "url": "https://api.test/session",
                            "expected_status": 200,
                            "json_fields": {"id": "owner"},
                        },
                    }
                ],
            },
            "execution": {},
        }
    )


def result(failed=False):
    return {
        "test_case_id": "session",
        "executions": [],
        "findings": [],
        "preflight": [
            {
                "identity_id": "owner",
                "status": "failed" if failed else "passed",
                "reason": "credential_rejected" if failed else "identity_verified",
                "status_code": 401 if failed else 200,
            }
        ],
    }


@pytest.mark.parametrize("failed", [False, True])
def test_result_keeps_preflight_and_unresolved_binding(monkeypatch, tmp_path, failed):
    monkeypatch.setenv("OWNER_TOKEN", "local-secret")

    def run(job, out, timeout=None):
        assert job["config"]["test_case"]["identities"][0]["credential"]["value"] == "local-secret"
        out.write_text(json.dumps(result(failed)), encoding="utf-8")
        return 3 if failed else 0

    h = handlers.VardrGateHandler()
    with patch("vardrrunner.runner.run_vardrgate", side_effect=run):
        out = h.execute([], tmp_path, cfg())
    assert "local-secret" not in out.read_text()
    assert json.loads(out.read_text())["case_hash"]
    client = MagicMock()
    summary = h.upload(client, "eng", out, job_id="job")
    assert client.upload_job_result.call_args.args[1]["preflight"] == result(failed)["preflight"]
    assert bool(h.completion_error(out)) == failed
    assert ("preflight failed" in summary) == failed


@pytest.mark.parametrize(
    "rows,exit_code",
    [
        (None, 0),
        ([], 0),
        ([{}], 0),
        (result()["preflight"] * 2, 0),
        (result()["preflight"], 3),
        (result(True)["preflight"], 0),
        ([{**result()["preflight"][0], "body": "secret"}], 0),
        ([{**result()["preflight"][0], "identity_id": "foreign"}], 0),
        ([{**result()["preflight"][0], "status_code": True}], 0),
    ],
)
def test_invalid_or_missing_preflight_report_fails(monkeypatch, tmp_path, rows, exit_code):
    monkeypatch.setenv("OWNER_TOKEN", "local-secret")

    def run(job, out, timeout=None):
        out.write_text(json.dumps({**result(), "preflight": rows}), encoding="utf-8")
        return exit_code

    with patch("vardrrunner.runner.run_vardrgate", side_effect=run):
        with pytest.raises(runner.ToolError, match="preflight result"):
            handlers.VardrGateHandler().execute([], tmp_path, cfg())


def test_runner_requires_new_binary_before_any_request(tmp_path):
    p = MagicMock()
    p.wait.return_value = 1  # older Gate rejects unknown flag
    with patch("vardrrunner.runner._spawn_tool", return_value=p) as spawn:
        with pytest.raises(runner.ToolError, match="code 1"):
            runner.run_vardrgate(
                {"config": {"test_case": cfg().test_case}}, tmp_path / "result.json"
            )
    assert "--require-identity-preflight" in spawn.call_args.args[0]


@pytest.mark.parametrize("failed", [False, True])
def test_independent_reader_preflight_and_secret_are_retained(monkeypatch, tmp_path, failed):
    monkeypatch.setenv("OWNER_TOKEN", "local-secret")
    monkeypatch.setenv("READER_TOKEN", "reader-secret")
    config = cfg()
    config.test_case["write_verification"] = {
        "identity": {
            "id": "reader",
            "credential": {"type": "bearer", "value_env": "READER_TOKEN"},
            "preflight": {
                "url": "https://api.test/session",
                "expected_status": 200,
                "json_fields": {"id": "reader"},
            },
        }
    }
    diagnostic = {
        "identity_id": "reader",
        "status": "failed" if failed else "passed",
        "reason": "credential_rejected" if failed else "identity_verified",
        "status_code": 401 if failed else 200,
    }
    artifact = {
        **result(),
        "preflight": [*result()["preflight"], diagnostic],
        "assessments": [
            {
                "identity_id": "owner",
                "decision": "inconclusive",
                "credential_status": "preflight_passed",
            }
        ],
    }

    def run(job, out, timeout=None):
        assert (
            job["config"]["test_case"]["write_verification"]["identity"]["credential"]["value"]
            == "reader-secret"
        )
        out.write_text(json.dumps(artifact), encoding="utf-8")
        return 3 if failed else 0

    with patch("vardrrunner.runner.run_vardrgate", side_effect=run):
        out = handlers.VardrGateHandler().execute([], tmp_path, config)
    assert "reader-secret" not in out.read_text()
    assert config.test_case["write_verification"]["identity"]["credential"] == {
        "type": "bearer",
        "value_env": "READER_TOKEN",
    }
    client = MagicMock()
    handlers.VardrGateHandler().upload(client, "eng", out, job_id="job")
    assert client.upload_job_result.call_args.args[1]["assessments"] == artifact["assessments"]


def test_reader_only_preflight_still_requires_capable_gate(tmp_path):
    job = {
        "config": {
            "test_case": {
                "identities": [],
                "write_verification": {
                    "identity": {"id": "reader", "preflight": {"expected_status": 200}}
                },
            }
        }
    }
    p = MagicMock()
    p.wait.return_value = 1
    with patch("vardrrunner.runner._spawn_tool", return_value=p) as spawn:
        with pytest.raises(runner.ToolError):
            runner.run_vardrgate(job, tmp_path / "result.json")
    assert "--require-identity-preflight" in spawn.call_args.args[0]


@pytest.mark.parametrize("callers", [None, "invalid", {}, [None]])
def test_optional_reader_collection_preserves_invalid_caller_handling(callers):
    assert configs.gate_identities({"identities": callers}) == []


def test_recovery_uploads_failed_diagnostics_and_keeps_job_failed(tmp_path):
    store = Journal(tmp_path / "journal.db")
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    record = _run_at(store, Phase.EXECUTING, run_dir, tool="vardrgate_api_test")
    (run_dir / "vardrgate_result.json").write_text(json.dumps(result(True)))
    client = MagicMock()
    with patch("vardrrunner.recovery.process_alive", return_value=False):
        outcome = reconcile(store, client, "https://api.example.com")
    assert outcome.failed == 1 and outcome.recovered == 0
    assert store.get(record.run_id).status == "failed"
    client.complete_job.assert_called_once()
    assert client.complete_job.call_args.args[1] == "failed"


def test_deferred_failed_finalization_never_becomes_done(tmp_path):
    store = Journal(tmp_path / "journal.db")
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    record = _run_at(store, Phase.EXECUTING, run_dir, tool="vardrgate_api_test")
    (run_dir / "vardrgate_result.json").write_text(json.dumps(result(True)))
    client = MagicMock()
    client.complete_job.side_effect = RuntimeError("backend unavailable")
    with patch("vardrrunner.recovery.process_alive", return_value=False):
        assert reconcile(store, client, "https://api.example.com").deferred == 1
    assert store.get(record.run_id).phase == Phase.FINALIZING
    client.complete_job.side_effect = None
    assert reconcile(store, client, "https://api.example.com").failed == 1
    assert all(call.args[1] == "failed" for call in client.complete_job.call_args_list)
