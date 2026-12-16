"""
Tests for VardrRunner job queue commands and subfinder support.
All subprocess calls and HTTP calls are mocked.
"""

from unittest.mock import MagicMock, patch

import pytest
import typer

from vardrrunner import runner
from vardrrunner.commands import jobs as jobs_cmd
from vardrrunner.commands.run import run_subfinder

# ---------------------------------------------------------------------------
# runner.run_subfinder — subprocess args
# ---------------------------------------------------------------------------


def test_run_subfinder_uses_arg_list(tmp_path):
    output = tmp_path / "out.txt"
    process = MagicMock(pid=1234)
    process.wait.return_value = 0
    with patch("vardrrunner.runner._spawn_tool", return_value=process) as mock_spawn:
        runner.run_subfinder(["example.com", "target.io"], output)
        args = mock_spawn.call_args[0][0]
        assert isinstance(args, list), "subprocess must be called with a list"
        assert args[0] == "subfinder"
        assert "-dL" in args
        assert "-o" in args
        assert str(output) in args
        assert "-silent" in args


def test_run_subfinder_raises_on_nonzero_exit(tmp_path):
    output = tmp_path / "out.txt"
    process = MagicMock(pid=1234)
    process.wait.return_value = 1
    with patch("vardrrunner.runner._spawn_tool", return_value=process):
        with pytest.raises(runner.ToolError):
            runner.run_subfinder(["example.com"], output)


# ---------------------------------------------------------------------------
# run_subfinder command — wildcard extraction
# ---------------------------------------------------------------------------


def test_run_subfinder_command_extracts_wildcards(tmp_path):
    """Wildcard entries like *.example.com → subfinder runs against example.com."""
    client = MagicMock()
    client.scope.return_value = {
        "in": [
            {"value": "*.example.com", "kind": "domain"},
            {"value": "app.other.com", "kind": "domain"},
            {"value": "*.target.io", "kind": "domain"},
        ],
        "out": [],
    }
    client.import_file.return_value = {"import_record": {"imported_count": 5}}

    output_file = tmp_path / "subfinder.txt"
    output_file.write_text("sub1.example.com\nsub2.example.com\n")

    with (
        patch("vardrrunner.commands.run.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.run.api.VardrMapClient", return_value=client),
        patch("vardrrunner.commands.run.runner.check_tool"),
        patch("vardrrunner.commands.run._make_run_dir", return_value=tmp_path),
        patch("vardrrunner.commands.run.runner.run_subfinder", return_value=0) as mock_sf,
        patch("vardrrunner.commands.run.typer.confirm", return_value=True),
    ):
        run_subfinder("prog-1", yes=False)

    domains_passed = mock_sf.call_args[0][0]
    assert "example.com" in domains_passed
    assert "target.io" in domains_passed
    assert "app.other.com" not in domains_passed


def test_run_subfinder_command_no_wildcards_exits():
    """If no wildcard entries, the command exits with a message."""
    client = MagicMock()
    client.scope.return_value = {"in": [{"value": "app.example.com", "kind": "domain"}], "out": []}

    with (
        patch("vardrrunner.commands.run.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.run.api.VardrMapClient", return_value=client),
        patch("vardrrunner.commands.run.runner.check_tool"),
        pytest.raises(typer.Exit),
    ):
        run_subfinder("prog-1", yes=True)


# ---------------------------------------------------------------------------
# api.VardrMapClient — new methods
# ---------------------------------------------------------------------------


def test_client_pending_jobs():
    from vardrrunner.api import VardrMapClient

    client = VardrMapClient("http://api", "key")
    with patch.object(client, "get", return_value={"jobs": [{"id": "abc"}]}) as mock_get:
        result = client.pending_jobs()
    mock_get.assert_called_once_with("/jobs/pending")
    assert result == [{"id": "abc"}]


def _ok_response(json_data):
    """A successful requests.Response stand-in for the classified lifecycle calls."""
    r = MagicMock()
    r.ok = True
    r.status_code = 200
    r.json.return_value = json_data
    return r


def test_client_claim_job():
    from vardrrunner.api import VardrMapClient

    client = VardrMapClient("http://api", "key")
    with patch.object(
        client.session, "post", return_value=_ok_response({"status": "running"})
    ) as mock_post:
        client.claim_job("job-123")
    assert mock_post.call_args[0][0].endswith("/jobs/job-123/claim")


def test_client_complete_job_done():
    from vardrrunner.api import VardrMapClient

    client = VardrMapClient("http://api", "key")
    with patch.object(
        client.session, "patch", return_value=_ok_response({"status": "done"})
    ) as mock_patch:
        client.complete_job("job-123", "done")
    assert mock_patch.call_args.kwargs["json"] == {"status": "done"}


def test_client_complete_job_failed_with_error():
    from vardrrunner.api import VardrMapClient

    client = VardrMapClient("http://api", "key")
    with patch.object(
        client.session, "patch", return_value=_ok_response({"status": "failed"})
    ) as mock_patch:
        client.complete_job("job-123", "failed", error="timeout")
    assert mock_patch.call_args.kwargs["json"] == {
        "status": "failed",
        "error_message": "timeout",
    }
    assert mock_patch.call_args[0][0].endswith("/jobs/job-123")


# ---------------------------------------------------------------------------
# jobs.list_jobs
# ---------------------------------------------------------------------------


def test_list_jobs_no_pending(capsys):
    client = MagicMock()
    client.pending_jobs.return_value = []

    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
        pytest.raises(typer.Exit),
    ):
        jobs_cmd.list_jobs()


def test_list_jobs_shows_table(capsys):
    client = MagicMock()
    client.pending_jobs.return_value = [
        {
            "id": "abc123",
            "tool_type": "httpx",
            "target_source": "scope",
            "config": {},
            "created_at": "2026-06-09T10:00:00",
        },
    ]

    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
    ):
        jobs_cmd.list_jobs()  # should not raise


# ---------------------------------------------------------------------------
# jobs.run_jobs — happy path (httpx job)
# ---------------------------------------------------------------------------


def test_run_jobs_executes_httpx_job(installed_queue_guard, tmp_path):
    output_file = tmp_path / "httpx.jsonl"
    output_file.write_text('{"url":"https://example.com"}\n')

    job = {
        "id": "job-001",
        "engagement_id": "prog-1",
        "tool_type": "httpx",
        "target_source": "scope",
        "config": {"limit": 100},
    }

    client = MagicMock()
    client.pending_jobs.return_value = [job]
    client.scope.return_value = {"in": [{"value": "app.example.com"}], "out": []}
    client.import_file.return_value = {"import_record": {"imported_count": 1}}

    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
        patch("vardrrunner.commands.jobs.runner.tool_available", return_value=True),
        patch("vardrrunner.commands.jobs._make_run_dir", return_value=tmp_path),
        patch("vardrrunner.commands.jobs.runner.run_httpx", return_value=0),
    ):
        jobs_cmd.run_jobs(yes=True)

    client.claim_job.assert_called_once_with("job-001")
    client.complete_job.assert_called_once_with("job-001", "done")


def test_claim_capability_is_used_for_one_job_upload(installed_queue_guard, tmp_path):
    (tmp_path / "httpx.jsonl").write_text('{"url":"https://example.com"}\n')
    client = MagicMock()
    client.pending_jobs.return_value = [
        {
            "id": "job-token",
            "engagement_id": "prog-1",
            "tool_type": "httpx",
            "target_source": "scope",
            "config": {},
        }
    ]
    client.scope.return_value = {"in": [{"value": "app.example.com"}], "out": []}
    client.claim_job.return_value = {"upload_token": "a" * 43}
    client.import_file.return_value = {"import_record": {"imported_count": 1}}
    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
        patch("vardrrunner.commands.jobs.runner.tool_available", return_value=True),
        patch("vardrrunner.commands.jobs._make_run_dir", return_value=tmp_path),
        patch("vardrrunner.commands.jobs.runner.run_httpx", return_value=0),
    ):
        jobs_cmd.run_jobs(yes=True)
    client.bind_job_upload_token.assert_called_once_with("job-token", "a" * 43)
    client.clear_job_upload_token.assert_called_once_with("job-token")
    client.import_file.assert_called_once()
    client.complete_job.assert_called_once_with("job-token", "done")


def test_run_jobs_marks_failed_on_tool_timeout(installed_queue_guard, tmp_path):
    """A hung tool must mark the job failed, not freeze the runner."""
    from vardrrunner.runner import ToolTimeout

    job = {
        "id": "job-timeout",
        "engagement_id": "prog-1",
        "tool_type": "httpx",
        "target_source": "scope",
        "config": {"timeout": 1},
    }
    client = MagicMock()
    client.pending_jobs.return_value = [job]
    client.scope.return_value = {"in": [{"value": "app.example.com"}], "out": []}

    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
        patch("vardrrunner.commands.jobs.runner.tool_available", return_value=True),
        patch("vardrrunner.commands.jobs._make_run_dir", return_value=tmp_path),
        patch(
            "vardrrunner.commands.jobs.runner.run_httpx",
            side_effect=ToolTimeout("httpx timed out after 1s and was killed"),
        ),
    ):
        jobs_cmd.run_jobs(yes=True)  # must not raise — the run survives a hung tool

    client.claim_job.assert_called_once_with("job-timeout")
    assert client.complete_job.call_args[0][:2] == ("job-timeout", "failed")


def test_run_jobs_malformed_job_marks_failed(installed_queue_guard):
    """A job missing a required envelope field fails cleanly instead of crashing the loop."""
    job = {"id": "job-x", "engagement_id": "p", "target_source": "scope"}  # no tool_type
    client = MagicMock()
    client.pending_jobs.return_value = [job]

    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
    ):
        jobs_cmd.run_jobs(yes=True)  # must not raise

    client.claim_job.assert_not_called()
    args, kwargs = client.complete_job.call_args
    assert args[:2] == ("job-x", "failed")
    assert "malformed" in kwargs["error"]


def test_run_jobs_no_jobs_exits(installed_queue_guard):
    client = MagicMock()
    client.pending_jobs.return_value = []

    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
        pytest.raises(typer.Exit),
    ):
        jobs_cmd.run_jobs(yes=True)


def test_run_jobs_executes_subfinder_job(installed_queue_guard, tmp_path):
    """Subfinder job: extracts wildcard domains, runs subfinder, uploads as httpx."""
    sf_output = tmp_path / "subfinder.txt"
    sf_output.write_text("sub1.example.com\nsub2.example.com\n")

    job = {
        "id": "job-003",
        "engagement_id": "prog-1",
        "tool_type": "subfinder",
        "target_source": "scope",
        "config": {},
    }

    client = MagicMock()
    client.pending_jobs.return_value = [job]
    client.scope.return_value = {
        "in": [{"value": "*.example.com", "kind": "domain"}],
        "out": [],
    }
    client.import_file.return_value = {"import_record": {"imported_count": 2}}

    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
        patch("vardrrunner.commands.jobs.runner.tool_available", return_value=True),
        patch("vardrrunner.commands.jobs._make_run_dir", return_value=tmp_path),
        patch("vardrrunner.commands.jobs.runner.run_subfinder", return_value=0),
    ):
        jobs_cmd.run_jobs(yes=True)

    client.claim_job.assert_called_once_with("job-003")
    # Subfinder results are uploaded as "httpx" recon targets, not as "subfinder"
    assert client.import_file.call_args[0][1] == "httpx"
    client.complete_job.assert_called_once_with("job-003", "done")


def test_run_jobs_subfinder_no_wildcards_marks_done(installed_queue_guard):
    """Subfinder job with no wildcard scope entries is marked done without execution."""
    job = {
        "id": "job-004",
        "engagement_id": "prog-1",
        "tool_type": "subfinder",
        "target_source": "scope",
        "config": {},
    }

    client = MagicMock()
    client.pending_jobs.return_value = [job]
    client.scope.return_value = {
        "in": [{"value": "app.example.com", "kind": "domain"}],
        "out": [],
    }
    client.claim_job.return_value = {"upload_token": "a" * 43}

    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
        patch("vardrrunner.commands.jobs.runner.tool_available", return_value=True),
    ):
        jobs_cmd.run_jobs(yes=True)

    client.claim_job.assert_called_once_with("job-004")
    client.bind_job_upload_token.assert_called_once_with("job-004", "a" * 43)
    client.complete_job.assert_called_once_with("job-004", "done")
    client.clear_job_upload_token.assert_called_once_with("job-004")


def test_malformed_claim_capability_never_completes_job(installed_queue_guard):
    client = MagicMock()
    client.pending_jobs.return_value = [
        {
            "id": "job-bad-token",
            "engagement_id": "prog-1",
            "tool_type": "subfinder",
            "target_source": "scope",
            "config": {},
        }
    ]
    client.scope.return_value = {"in": [], "out": []}
    client.claim_job.return_value = {"upload_token": "bad\nheader"}
    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
        patch("vardrrunner.commands.jobs.runner.tool_available", return_value=True),
    ):
        jobs_cmd.run_jobs(yes=True)
    client.claim_job.assert_called_once_with("job-bad-token")
    client.bind_job_upload_token.assert_not_called()
    client.complete_job.assert_not_called()


def test_run_jobs_missing_tool_marks_failed(installed_queue_guard):
    job = {
        "id": "job-002",
        "engagement_id": "prog-1",
        "tool_type": "nuclei",
        "target_source": "scope",
        "config": {},
    }
    client = MagicMock()
    client.pending_jobs.return_value = [job]

    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
        patch("vardrrunner.commands.jobs.runner.tool_available", return_value=False),
    ):
        jobs_cmd.run_jobs(yes=True)

    client.claim_job.assert_not_called()
    client.complete_job.assert_called_once_with(
        "job-002", "failed", error="'nuclei' not found on PATH"
    )


def test_run_jobs_malformed_job_no_id_prints_message(installed_queue_guard):
    """Malformed job without an id field is printed, not marked via API."""
    job = {"engagement_id": "p", "target_source": "scope"}  # no id and no tool_type
    client = MagicMock()
    client.pending_jobs.return_value = [job]

    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
    ):
        jobs_cmd.run_jobs(yes=True)

    client.complete_job.assert_not_called()


def test_run_jobs_unknown_tool_type_marks_failed(installed_queue_guard):
    """A job with an unknown tool_type must be marked failed."""
    job = {
        "id": "job-unknown",
        "engagement_id": "prog-1",
        "tool_type": "masscan",
        "target_source": "scope",
        "config": {},
    }
    client = MagicMock()
    client.pending_jobs.return_value = [job]

    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
    ):
        jobs_cmd.run_jobs(yes=True)

    assert client.complete_job.call_args[0][1] == "failed"
    assert "masscan" in client.complete_job.call_args[1].get("error", "")


def test_run_jobs_invalid_config_marks_failed(installed_queue_guard):
    """Invalid tool config must be caught and the job marked failed before claiming."""
    job = {
        "id": "job-badcfg",
        "engagement_id": "prog-1",
        "tool_type": "nuclei",
        "target_source": "scope",
        "config": {"severity": "not_a_real_severity"},
    }
    client = MagicMock()
    client.pending_jobs.return_value = [job]

    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
        patch("vardrrunner.commands.jobs.runner.tool_available", return_value=True),
    ):
        jobs_cmd.run_jobs(yes=True)

    client.claim_job.assert_not_called()
    assert client.complete_job.call_args[0][1] == "failed"


def test_run_jobs_target_resolution_failure_marks_failed(installed_queue_guard):
    """If resolve_targets raises, the job must be marked failed."""
    job = {
        "id": "job-resolv",
        "engagement_id": "prog-1",
        "tool_type": "httpx",
        "target_source": "scope",
        "config": {},
    }
    client = MagicMock()
    client.pending_jobs.return_value = [job]
    client.scope.side_effect = RuntimeError("backend error")

    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
        patch("vardrrunner.commands.jobs.runner.tool_available", return_value=True),
    ):
        jobs_cmd.run_jobs(yes=True)

    client.claim_job.assert_not_called()
    assert client.complete_job.call_args[0][1] == "failed"


def test_run_jobs_claim_failure_does_not_mark_failed(installed_queue_guard, tmp_path):
    """If claim fails (409 race), the job is abandoned silently — not marked failed."""
    job = {
        "id": "job-race",
        "engagement_id": "prog-1",
        "tool_type": "httpx",
        "target_source": "scope",
        "config": {},
    }
    client = MagicMock()
    client.pending_jobs.return_value = [job]
    client.scope.return_value = {"in": [{"value": "app.example.com"}], "out": []}
    client.claim_job.side_effect = RuntimeError("409 Conflict")

    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
        patch("vardrrunner.commands.jobs.runner.tool_available", return_value=True),
        patch("vardrrunner.commands.jobs._make_run_dir", return_value=tmp_path),
    ):
        jobs_cmd.run_jobs(yes=True)  # must not raise

    client.complete_job.assert_not_called()


def test_run_jobs_no_output_marks_done(installed_queue_guard, tmp_path):
    """A job whose tool produces no output file must be marked done (not failed)."""
    job = {
        "id": "job-noout",
        "engagement_id": "prog-1",
        "tool_type": "httpx",
        "target_source": "scope",
        "config": {},
    }
    client = MagicMock()
    client.pending_jobs.return_value = [job]
    client.scope.return_value = {"in": [{"value": "app.example.com"}], "out": []}

    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
        patch("vardrrunner.commands.jobs.runner.tool_available", return_value=True),
        patch("vardrrunner.commands.jobs._make_run_dir", return_value=tmp_path),
        patch("vardrrunner.commands.jobs.runner.run_httpx", return_value=0),
    ):
        jobs_cmd.run_jobs(yes=True)

    # tool output file doesn't exist → complete_job("done")
    assert client.complete_job.call_args[0][1] == "done"


def test_run_jobs_generic_exception_marks_failed(installed_queue_guard, tmp_path):
    """An unexpected exception during execution must mark the job failed."""
    output_file = tmp_path / "httpx.jsonl"
    output_file.write_text('{"url":"https://example.com"}\n')

    job = {
        "id": "job-exc",
        "engagement_id": "prog-1",
        "tool_type": "httpx",
        "target_source": "scope",
        "config": {},
    }
    client = MagicMock()
    client.pending_jobs.return_value = [job]
    client.scope.return_value = {"in": [{"value": "app.example.com"}], "out": []}

    with (
        patch("vardrrunner.commands.jobs.config.require_auth", return_value=("http://api", "key")),
        patch("vardrrunner.commands.jobs.api.VardrMapClient", return_value=client),
        patch("vardrrunner.commands.jobs.runner.tool_available", return_value=True),
        patch("vardrrunner.commands.jobs._make_run_dir", return_value=tmp_path),
        patch("vardrrunner.commands.jobs.runner.run_httpx", side_effect=RuntimeError("disk full")),
    ):
        jobs_cmd.run_jobs(yes=True)

    assert client.complete_job.call_args[0][1] == "failed"


@pytest.mark.parametrize(
    ("answer", "changed", "expected_exit"),
    [("n\n", False, 0), ("", False, 1), ("y\n", True, 1)],
    ids=["decline", "close", "stale-at-confirmation"],
)
def test_exact_request_prompt_has_no_write_side_effects(
    tmp_path, monkeypatch, answer, changed, expected_exit
):
    from rich.console import Console
    from typer.testing import CliRunner

    from vardrrunner import egress_context, ordinary_recovery
    from vardrrunner.cli import app

    job_id = "8fac65d9-94dc-4f85-87ef-02bb820edffa"
    engagement = "a392c784-fdce-426a-b76a-3aad2ed5e5e4"
    binding = "a" * 64
    requested_at = "2026-12-10T14:00:00+00:00"
    url = "https://vardrsec.localhost:8443/backend"
    path = f"/engagements/{engagement}/jobs/{job_id}/ordinary-launch/{binding}"
    job = {
        "id": job_id,
        "program_id": engagement,
        "status": "pending",
        "tool_type": "httpx",
        "target_source": "scope",
        "config": {},
    }
    request = {"job": job, "request_id": ordinary_recovery.request_id(job_id)}
    client = MagicMock()
    client.ordinary_request.side_effect = [
        request,
        {**request, "job": {**job, "status": "running"}},
    ]
    client.scope.return_value = {
        "in": [{"kind": "url", "value": "https://example.test"}],
        "out": [],
    }
    journal = tmp_path / "journal.sqlite3"
    monkeypatch.setattr(jobs_cmd, "console", Console(force_terminal=True))
    monkeypatch.setattr(jobs_cmd, "_request_has_terminal", lambda: True)
    monkeypatch.setattr(jobs_cmd.execution_control, "available", lambda: True)
    monkeypatch.setattr(jobs_cmd.runner, "tool_available", lambda _: True)
    monkeypatch.setattr(jobs_cmd.config, "require_auth", lambda: (url, "fixture"))
    monkeypatch.setattr(jobs_cmd.config, "journal_file", lambda: journal)
    monkeypatch.setattr(jobs_cmd.api, "VardrMapClient", lambda *args, **kwargs: client)
    monkeypatch.setattr(
        egress_context,
        "require",
        lambda: egress_context.Binding(0, job_id, jobs_cmd.config.url_origin(url)),
    )
    decision = typer.confirm

    def confirm(*args, **kwargs):
        assert not journal.exists()
        client.claim_job.assert_not_called()
        client.post.assert_not_called()
        return decision(*args, **kwargs)

    monkeypatch.setattr(typer, "confirm", confirm)
    with patch.object(jobs_cmd, "send_heartbeat") as heartbeat:
        result = CliRunner().invoke(
            app, ["jobs", "run-request", job_id, engagement, binding, requested_at], input=answer
        )
    assert result.exit_code == expected_exit, (result.output, result.exception)
    assert "Run httpx against 1 target(s)?" in result.output
    assert not journal.exists()
    client.claim_job.assert_not_called()
    client.complete_job.assert_not_called()
    client.post.assert_not_called()
    heartbeat.assert_not_called()
    assert client.ordinary_request.call_count == (2 if changed else 1)
    client.ordinary_request.assert_called_with(path, requested_at)


@pytest.mark.parametrize("valid", [False, True])
def test_dashboard_request_requires_server_authority_and_controlled_runtime(monkeypatch, valid):
    from vardrrunner import egress_context, ordinary_recovery

    job_id = "8fac65d9-94dc-4f85-87ef-02bb820edffa"
    engagement = "a392c784-fdce-426a-b76a-3aad2ed5e5e4"
    binding = "a" * 64
    stamp = "2026-12-10T14:00:00+00:00"
    url = "https://vardrsec.localhost:8443/backend"
    job = {
        "id": job_id,
        "program_id": engagement,
        "status": "pending",
        "tool_type": "httpx",
        "target_source": "scope",
        "config": {},
    }
    reply = {"job": job, "request_id": ordinary_recovery.request_id(job_id)}
    if valid:
        reply.update(dashboard_authority="dashboard-tools/2", dashboard_target="example.test")
    client = MagicMock()
    client.ordinary_request.return_value = reply
    monkeypatch.setattr(jobs_cmd, "_request_has_terminal", lambda: False)
    monkeypatch.setattr(jobs_cmd.execution_control, "available", lambda: True)
    monkeypatch.setattr(
        jobs_cmd.config, "require_auth", lambda: (url, "vmap_dashboard_" + "a" * 43)
    )
    monkeypatch.setattr(jobs_cmd.api, "VardrMapClient", lambda *args, **kwargs: client)
    monkeypatch.setattr(
        egress_context,
        "require",
        lambda: egress_context.Binding(0, job_id, jobs_cmd.config.url_origin(url)),
    )
    execute = MagicMock()
    monkeypatch.setattr(jobs_cmd, "_execute_one", execute)
    if valid:
        jobs_cmd.run_request(job_id, engagement, binding, stamp)
        assert execute.call_args.args[3] is True
        assert execute.call_args.kwargs["controlled"] is True
        assert execute.call_args.kwargs["dashboard_target"] == "example.test"
    else:
        with pytest.raises(typer.Exit):
            jobs_cmd.run_request(job_id, engagement, binding, stamp)
        execute.assert_not_called()


@pytest.mark.parametrize(
    "tool,target,options",
    [
        ("nuclei", "example.test", {"severity": "low"}),
        ("subfinder", "example.test", {}),
        ("dnsx", "example.test", {}),
        ("naabu", "example.test", {}),
        ("katana", "https://example.test/", {"depth": 1}),
        ("gau", "example.test", {}),
        ("ffuf", "https://example.test", {"wordlist": "common"}),
        ("dalfox", "https://example.test/?id=1", {}),
        (
            "vardrgate_api_test",
            "https://example.test/api",
            {"test_case": {"request": {"url": "https://example.test/api"}}},
        ),
        ("nuclei", ["https://a.example.test/", "https://b.example.test/"], {}),
    ],
)
def test_dashboard_request_accepts_selected_tool_profiles(monkeypatch, tool, target, options):
    from vardrrunner import egress_context, ordinary_recovery

    job_id = "8fac65d9-94dc-4f85-87ef-02bb820edffa"
    engagement = "a392c784-fdce-426a-b76a-3aad2ed5e5e4"
    binding = "a" * 64
    stamp = "2026-12-10T14:00:00+00:00"
    url = "https://vardrsec.localhost:8443/backend"
    job = {
        "id": job_id,
        "program_id": engagement,
        "status": "pending",
        "tool_type": tool,
        "target_source": "scope",
        "config": options,
    }
    reply = {
        "job": job,
        "request_id": ordinary_recovery.request_id(job_id),
        "dashboard_authority": "dashboard-tools/2",
        "dashboard_targets" if isinstance(target, list) else "dashboard_target": target,
    }
    if isinstance(target, list):
        job["target_source"] = "recon"
        job["depends_on"] = "7ecfe37f-7709-44c4-8bfa-d7f46b09b474"
    client = MagicMock()
    client.ordinary_request.return_value = reply
    monkeypatch.setattr(jobs_cmd.execution_control, "available", lambda: True)
    monkeypatch.setattr(
        jobs_cmd.config, "require_auth", lambda: (url, "vmap_dashboard_" + "a" * 43)
    )
    monkeypatch.setattr(jobs_cmd.api, "VardrMapClient", lambda *args, **kwargs: client)
    monkeypatch.setattr(
        egress_context,
        "require",
        lambda: egress_context.Binding(0, job_id, jobs_cmd.config.url_origin(url)),
    )
    execute = MagicMock()
    monkeypatch.setattr(jobs_cmd, "_execute_one", execute)
    jobs_cmd.run_request(job_id, engagement, binding, stamp)
    assert execute.call_args.kwargs["controlled"] is True
    assert execute.call_args.kwargs["dashboard_target"] == target


def test_dashboard_recon_executes_only_map_selected_targets(monkeypatch):
    from rich.console import Console

    from vardrrunner import egress_context

    selected = ["https://allowed.example.test/"]
    client = MagicMock()
    client.base = "https://vardrsec.localhost:8443/backend"
    handler = MagicMock()
    handler.tool = "nuclei"
    handler.parse_config.return_value = jobs_cmd.configs.NucleiConfig.from_dict({})
    handler.resolve_targets.side_effect = AssertionError("broad recon lookup")
    monkeypatch.setattr(
        jobs_cmd.egress_context,
        "require",
        lambda: egress_context.Binding(0, None, "https://vardrsec.localhost:8443"),
    )
    monkeypatch.setattr(jobs_cmd.handlers, "REGISTRY", {"nuclei": handler})
    monkeypatch.setattr(jobs_cmd.runner, "tool_available", lambda tool: True)

    class SelectedTargets(Exception):
        pass

    def capture_targets(targets, *_):
        raise SelectedTargets(targets)

    monkeypatch.setattr(jobs_cmd, "_confirm", capture_targets)

    with pytest.raises(SelectedTargets) as exc:
        jobs_cmd._execute_one(
            client,
            Console(),
            {
                "id": "job-1",
                "engagement_id": "engagement-1",
                "tool_type": "nuclei",
                "target_source": "recon",
                "config": {},
            },
            True,
            dashboard_target=selected,
        )
    assert exc.value.args[0] == selected
    handler.resolve_targets.assert_not_called()
    client.recon_targets.assert_not_called()


def test_controlled_ffuf_preflight_runs_inside_owned_child(monkeypatch):
    from vardrrunner import execution_control

    control = object()
    run = MagicMock(return_value=0)
    monkeypatch.setattr(execution_control, "current", lambda: control)
    monkeypatch.setattr(execution_control, "run", run)
    assert runner.probe_reachable("https://example.test") is None
    assert run.call_args.args[0][1:3] == ["-m", "vardrrunner.reachability_probe"]
    assert run.call_args.args[-1] is control
    run.return_value = 1
    assert runner.probe_reachable("https://example.test") == "reachability preflight failed"


def test_delegated_scope_uses_scoped_endpoint(monkeypatch):
    from vardrrunner.api import VardrMapClient

    client = object.__new__(VardrMapClient)
    client._dashboard_delegation = True
    observed = []
    monkeypatch.setattr(client, "get", lambda path: observed.append(path) or {"in": []})
    assert client.scope("selected") == {"in": []}
    assert observed == ["/engagements/selected/scope"]


@pytest.mark.parametrize(
    "handler,scope,options,expected",
    [
        ("HttpxHandler", "example.test", {}, "example.test"),
        ("NucleiHandler", "example.test", {}, "example.test"),
        ("NmapHandler", "example.test", {}, "example.test"),
        ("DnsxHandler", "example.test", {}, "example.test"),
        ("NaabuHandler", "example.test", {}, "example.test"),
        ("KatanaHandler", "https://example.test/", {}, "https://example.test/"),
        ("DalfoxHandler", "https://example.test/?id=1", {}, "https://example.test/?id=1"),
        ("SubfinderHandler", "*.example.test", {}, "example.test"),
        ("GauHandler", "*.example.test", {}, "example.test"),
        ("FfufHandler", "https://example.test", {"wordlist": "common"}, "https://example.test"),
    ],
)
def test_dashboard_scope_target_matches_handler_resolution(handler, scope, options, expected):
    from vardrrunner import handlers

    tool = getattr(handlers, handler)()
    client = MagicMock()
    client.scope.return_value = {"in": [{"value": scope}], "out": []}
    cfg = tool.parse_config(options)
    assert tool.resolve_targets(client, "engagement", "scope", cfg) == [expected]
