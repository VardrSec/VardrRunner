"""
Job queue commands: list pending jobs and run them locally.

The UI creates job records; VardrRunner polls /jobs/pending, claims each job,
runs the matching tool handler, and reports lifecycle events. This module owns the
uniform *lifecycle* (availability → config → targets → claim → run → upload →
done/fail); the per-tool specifics live in ``vardrrunner.handlers``.
"""

import dataclasses
import json
import logging
import re
import sqlite3
import sys
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractContextManager, ExitStack, nullcontext
from typing import Any, cast
from uuid import UUID

import requests
import typer
from rich.console import Console
from rich.table import Table

from vardrrunner import (
    api,
    compatibility,
    config,
    configs,
    controlled_jobs,
    credential_grants,
    egress_context,
    errors,
    execution_control,
    handlers,
    ordinary_recovery,
    policy,
    redaction,
    resources,
    runner,
    target_safety,
)
from vardrrunner import target_budget as target_limits
from vardrrunner import targets as targets_module
from vardrrunner.commands.heartbeat import send_heartbeat
from vardrrunner.commands.run import _confirm, _make_run_dir
from vardrrunner.journal import Journal, JournalError, Phase, RunRecord, utc_now
from vardrrunner.recovery import reconcile
from vardrrunner.terminal import operator_console

console = operator_console()

_AUDIT_CONFIG_FIELDS = frozenset(
    {"limit", "status_code", "severity", "templates", "timeout", "top_ports", "timing"}
)


def _journal_profile(tool_type: str, cfg: dict) -> dict:
    """Keep operational settings while excluding targets, requests, and credentials."""
    profile = {key: cfg[key] for key in _AUDIT_CONFIG_FIELDS if key in cfg}
    if tool_type == "vardrgate_api_test" and isinstance(cfg.get("execution"), dict):
        profile["execution"] = redaction.redact(cfg["execution"])
    return profile


def list_jobs() -> None:
    """Show all pending scan jobs for the authenticated user."""
    url, key = config.require_auth()
    client = api.VardrMapClient(url, key)
    jobs = client.pending_jobs()

    if not jobs:
        console.print("[dim]No pending jobs.[/dim]")
        raise typer.Exit(0)

    table = Table(title="Pending Scan Jobs")
    table.add_column("ID", style="dim", no_wrap=True)
    table.add_column("Tool", style="bold")
    table.add_column("Source")
    table.add_column("Config", style="dim")
    table.add_column("Created")

    for j in jobs:
        safe_cfg = redaction.redact(j.get("config") or {})
        cfg_str = "  ".join(f"{k}={v}" for k, v in safe_cfg.items())
        table.add_row(
            redaction.redact_text(str(j["id"]))[:8] + "…",
            redaction.redact_text(str(j["tool_type"])),
            redaction.redact_text(str(j["target_source"])),
            cfg_str or "—",
            redaction.redact_text(str(j.get("created_at", "")))[:16],
        )

    console.print(table)


def _emit(client: api.VardrMapClient, job_id: str, kind: str, text: str = "") -> None:
    """Post a job event, sanitized.

    Event text is written to the backend and rendered in its Terminal, so this
    is a trust boundary: everything crossing it goes through the redactor first.
    Failures are logged rather than raised — a lost event must not fail a job
    that otherwise succeeded.
    """
    try:
        client.post_event(job_id, kind, redaction.redact_text(text))
    except Exception as e:
        logging.warning(
            "Failed to post event %r for job %s: %s", kind, job_id, redaction.redact_exception(e)
        )


def _fail_job(client: api.VardrMapClient, con: Console, job_id: str, error: str) -> None:
    """Mark a job failed and emit the matching event — the single failure path.

    The reason is sanitized before it reaches the terminal *or* the backend.
    Failure messages routinely quote the command, URL or payload that failed,
    which is precisely where a credential ends up.
    """
    safe = redaction.redact_text(error)[:500]
    con.print(f"[red]Job failed:[/red] {redaction.redact_rich_text(error)[:500]}")
    client.complete_job(job_id, "failed", error=safe)
    _emit(client, job_id, "failed", safe)


def _complete_done(client: api.VardrMapClient, job_id: str, note: str = "") -> None:
    """Mark a job done and emit the matching event — the single success path."""
    client.complete_job(job_id, "done")
    _emit(client, job_id, "done", note)


def _retain_plain_claim_evidence(
    claimed: dict, evidence: dict, record: RunRecord, journal: Journal
) -> None:
    binding = evidence["installation_hint"]
    expected = {
        "request_id": evidence["request_id"],
        "job_id": record.job_id,
        "engagement_id": record.engagement_id,
        "binding": binding,
        "run_id": record.run_id,
    }
    fields = set(expected) | {"association_sha256", "claim_nonce"}
    receipt = claimed.get("ordinary_claim_evidence")
    if (
        not isinstance(receipt, dict)
        or set(receipt) != fields
        or any(receipt[key] != value for key, value in expected.items())
        or not ordinary_recovery.is_digest(receipt["association_sha256"])
    ):
        logging.warning("Ordinary claim evidence was not acknowledged by Map")
        return
    digest = receipt["association_sha256"]
    nonce = receipt["claim_nonce"]
    if not ordinary_recovery.is_digest(nonce) or digest != ordinary_recovery.claim_digest(
        expected["request_id"],
        record.job_id,
        record.engagement_id,
        record.backend_url,
        binding,
        record.run_id,
        nonce,
    ):
        logging.warning("Ordinary claim evidence commitment was not verified")
        return
    try:
        journal.record_ordinary_recovery(
            record.run_id,
            job_id=record.job_id,
            engagement_id=record.engagement_id,
            origin=record.backend_url,
            request_id=expected["request_id"],
            installation_binding=expected["binding"],
            association_sha256=digest,
            plain_claim=True,
            claim_nonce=nonce,
        )
    except (JournalError, sqlite3.Error):
        logging.warning("Ordinary claim evidence could not be retained locally")


def _upload_failure_state(error: Exception) -> str:
    response = error.response if isinstance(error, requests.HTTPError) else None
    if response is not None and response.status_code in {
        400,
        401,
        403,
        404,
        405,
        410,
        413,
        415,
        422,
    }:
        return "failed"
    return "unknown"


def _require_duration_control(seconds: int | None, controlled: bool) -> None:
    if seconds is not None and (
        not controlled or type(seconds) is not int or not 1 <= seconds <= 86400
    ):
        raise configs.ConfigError(
            "duration budget requires controlled execution and 1–86400 seconds"
        )


def _execute_one(
    client: api.VardrMapClient,
    con: Console,
    job: dict,
    yes: bool,
    journal_store: Journal | None = None,
    backend_url: str | None = None,
    limits: resources.RunnerLimits = resources.DEFAULT_LIMITS,
    controlled: bool = False,
    expiring_grants: bool = False,
    concurrency_budget: bool = False,
    target_budget: bool = False,
    duration_budget: int | None = None,
    recovery_context: ordinary_recovery.Context | None = None,
    ordinary_request: tuple[str, str, str] | None = None,
    dashboard_target: str | list[str] | None = None,
) -> None:
    """Run a single job through the uniform lifecycle, delegating specifics to its handler."""
    binding = egress_context.require()
    if binding.job_id is not None and job.get("id") != binding.job_id:
        raise egress_context.GuardError("job is outside this invocation's destination grant")
    _require_duration_control(duration_budget, controlled)
    if recovery_context is not None:
        if not execution_control.available():
            raise ValueError(
                "Ordinary recovery requires supported controlled process-tree ownership"
            )
        recovery_context.check(job, str(client.base), binding.job_id, controlled, yes)
    if expiring_grants:
        with credential_grants.required(str(client.base)):
            return _execute_one(
                client,
                con,
                job,
                yes,
                journal_store,
                backend_url,
                limits,
                controlled,
                concurrency_budget=concurrency_budget,
                target_budget=target_budget,
                duration_budget=duration_budget,
                recovery_context=recovery_context,
            )
    # Validate the job envelope before touching any field — a drifted/partial payload
    # must fail cleanly, not crash the loop with a KeyError.
    try:
        env = configs.JobEnvelope.from_dict(job)
    except configs.ConfigError as e:
        job_id = job.get("id")
        if job_id and ordinary_request is None:
            _fail_job(client, con, str(job_id), f"malformed job: {e}")
        else:
            con.print(f"[red]Skipping malformed job:[/red] {redaction.redact_rich_exception(e)}")
        return

    job_id = env.id
    tool_type = env.tool_type
    target_src = env.target_source
    engagement_id = env.engagement_id
    cfg = env.config

    record: RunRecord | None = None
    if controlled:
        if journal_store is None and ordinary_request is None:
            raise ValueError("controlled execution requires a durable journal")
        client = cast(
            api.VardrMapClient,
            controlled_jobs.OwnedClient(
                client, concurrency_budget=concurrency_budget, duration_seconds=duration_budget
            ),
        )

    def begin_run(store: Journal) -> RunRecord:
        started = store.begin(
            job_id=job_id,
            backend_url=backend_url or str(client.base),
            engagement_id=engagement_id,
            job_type=tool_type,
            tool=tool_type,
            target_source=target_src,
            command_profile={
                **_journal_profile(tool_type, cfg),
                **({"controlled": True} if controlled else {}),
                **(
                    {"grant_policy": "expiring/1"}
                    if credential_grants.current() is not None
                    else {}
                ),
            },
            job_schema_version=env.schema_version,
        )
        if started.phase != Phase.DISCOVERED:
            raise errors.RunnerError(
                f"job {job_id} already has unfinished journal run {started.run_id}"
            )
        return store.transition(started.run_id, Phase.VALIDATING)

    if journal_store is not None:
        record = begin_run(journal_store)

    preview_events: list[tuple[str, str]] = []

    def report_preview(kind: str, message: str) -> None:
        if ordinary_request is None:
            _emit(client, job_id, kind, message)
        else:
            preview_events.append((kind, message))

    def finish(
        phase: Phase,
        status: str,
        category: errors.FailureCategory | None = None,
        reason: str = "",
    ) -> None:
        if journal_store is not None and record is not None:
            journal_store.finish(
                record.run_id,
                phase,
                status=status,
                failure_category=category.value if category else None,
                failure_reason=reason or None,
            )

    def fail(category: errors.FailureCategory, reason: str) -> None:
        if ordinary_request is not None and record is None:
            con.print(f"[red]Request held:[/red] {redaction.redact_rich_text(reason)}")
            raise typer.Exit(1)
        _fail_job(client, con, job_id, reason)
        finish(Phase.FAILED, "failed", category, reason)

    con.rule(redaction.redact_rich_text(f"Job {job_id[:8]}… — {tool_type} / {target_src}"))

    handler = handlers.REGISTRY.get(tool_type)
    if handler is None:
        fail(
            errors.FailureCategory.UNSUPPORTED_JOB,
            runner.disabled_tool_reason(tool_type) or f"unknown tool type {tool_type!r}",
        )
        return
    if controlled and not execution_control.available():
        fail(
            errors.FailureCategory.UNSUPPORTED_JOB,
            "controlled process-tree ownership is unavailable in this Runner",
        )
        return
    # Capability check before claiming — never claim work this runner can't do.
    if not runner.tool_available(handler.tool):
        fail(errors.FailureCategory.TOOL_MISSING, f"'{handler.tool}' not found on PATH")
        return

    target_guard = None
    try:
        tool_cfg = handler.parse_config(cfg)
        if isinstance(tool_cfg, configs.VardrGateConfig):
            # Refuse before claiming: credential references must be approved on
            # this machine for this engagement and the case's targets (ADR 0023).
            tool_cfg = dataclasses.replace(tool_cfg, engagement_id=engagement_id)
            handlers.check_gate_case(tool_cfg.test_case, engagement_id)
        elif credential_grants.current() is not None:
            raise credential_grants.GrantError("expiring_grants_profile_supports_gate_only")
        if target_budget:
            if not isinstance(client, controlled_jobs.OwnedClient):
                raise configs.ConfigError("target budgets require controlled execution")
            client.target_binding, target_guard = target_limits.prepare(tool_cfg)
            if isinstance(tool_cfg, configs.VardrGateConfig):
                tool_cfg = dataclasses.replace(tool_cfg, execution=target_guard["execution"])
    except configs.ConfigError as e:
        fail(errors.FailureCategory.INVALID_CONFIG, f"invalid config: {e}")
        return

    try:
        # Map has already resolved and scoped this delegated recon stage. A
        # second general recon lookup could include newly discovered exclusions
        # or rows imported while the previous pipeline stage was running.
        if dashboard_target is not None and target_src == "recon":
            resolved_targets = (
                dashboard_target if isinstance(dashboard_target, list) else [dashboard_target]
            )
        else:
            resolved_targets = handler.resolve_targets(client, engagement_id, target_src, tool_cfg)
    except Exception as e:  # resolution failure must not crash the loop
        fail(errors.FailureCategory.TARGET_RESOLUTION, f"failed to resolve targets: {e}")
        return
    try:
        targets = targets_module.validate_targets(resolved_targets)
    except targets_module.TargetValidationError as e:
        fail(errors.FailureCategory.TARGET_VALIDATION, str(e))
        return
    if dashboard_target is not None and sorted(targets) != sorted(
        dashboard_target if isinstance(dashboard_target, list) else [dashboard_target]
    ):
        fail(errors.FailureCategory.TARGET_VALIDATION, "Dashboard authorized target changed")
        return
    if len(targets) > limits.max_targets:
        fail(
            errors.FailureCategory.TARGET_LIMIT,
            f"resolved target count {len(targets)} exceeds local limit {limits.max_targets}",
        )
        return

    stats = target_safety.summarize(resolved_targets, targets)
    report_preview("target_stats", stats.summary())

    # Advisory classification (loopback / link-local / cloud metadata). Shown and
    # recorded, never blocking — the operator owns where they aim, exactly as
    # with the backend's scope findings.
    for finding in target_safety.assess(targets):
        con.print(f"[yellow]⚠ {redaction.redact_rich_text(finding.describe())}[/yellow]")
        report_preview("target_warning", finding.describe())

    # Local deny rules are the one thing that blocks, and only when the operator
    # configured them. The override is an env var so it also works on this,
    # the unattended path, where there is no command line.
    denied: tuple[target_safety.TargetFinding, ...] = ()
    rules = target_safety.load_deny_rules()
    if rules:
        allowed, denied = target_safety.apply_deny_rules(targets, rules)
        if denied and target_safety.override_enabled():
            for finding in denied:
                report_preview("deny_override", finding.describe())
            denied = ()
        elif denied:
            for finding in denied:
                con.print(f"[red]blocked:[/red] {redaction.redact_rich_text(finding.describe())}")
                report_preview("target_blocked", finding.describe())
            if not allowed:
                fail(
                    errors.FailureCategory.TARGET_DENIED,
                    f"all {len(targets)} target(s) blocked by local deny rules",
                )
                return
            targets = allowed

    if journal_store is not None and record is not None:
        record = journal_store.transition(
            record.run_id, Phase.TARGETS_RESOLVED, target_count=len(targets)
        )

    if targets and isinstance(tool_cfg, configs.VardrGateConfig):
        for identity_id, source, name in handlers.credential_references(tool_cfg.test_case):
            con.print(
                f"  credential {redaction.redact_rich_text(identity_id)}: approved {source} "
                f"reference {redaction.redact_rich_text(name)}"
            )
    if ordinary_request is not None and not targets:
        fail(errors.FailureCategory.TARGET_VALIDATION, "No eligible targets for this request")
    if targets:
        _confirm(targets, tool_type, yes)

        if ordinary_request is not None:
            path, requested_at, _ = ordinary_request
            if (
                _read_request(client, path, requested_at, job_id, dashboard_target=dashboard_target)
                != job
            ):
                raise errors.RunnerError(
                    "The selected request changed. Refresh Jobs and reopen it."
                )
            report = send_heartbeat(quiet=True)
            if isinstance(report, compatibility.CompatibilityReport) and not report.compatible:
                raise errors.RunnerError("Jobs blocked by backend compatibility policy")
            journal_store = Journal(config.journal_file())
            reconcile(journal_store, client, str(client.base), con, job_id=job_id)
            record = begin_run(journal_store)
            record = journal_store.transition(
                record.run_id, Phase.TARGETS_RESOLVED, target_count=len(targets)
            )
            for kind, message in preview_events:
                _emit(client, job_id, kind, message)
        try:
            resources.ensure_free_space(config.runs_dir(), limits.min_free_disk_bytes)
        except resources.ResourceLimitError as e:
            fail(errors.FailureCategory.RESOURCE_LIMIT, str(e))
            return

    claim_evidence = None
    if ordinary_request is not None and record is not None and not controlled:
        claim_evidence = {
            "request_id": ordinary_recovery.request_id(job_id),
            "run_id": record.run_id,
            "engagement_id": engagement_id,
            "installation_hint": ordinary_request[2],
        }
    elif targets and not yes and not controlled and binding.job_id == job_id and record is not None:
        try:
            optional = ordinary_recovery.load_claim_evidence(job, binding.job_id, str(client.base))
        except (OSError, ValueError):
            optional = None
        if optional is not None:
            claim_evidence = {
                "request_id": ordinary_recovery.request_id(job_id),
                "run_id": record.run_id,
                "engagement_id": engagement_id,
                "installation_hint": optional.binding,
            }

    if journal_store is not None and record is not None:
        record = journal_store.transition(record.run_id, Phase.CLAIMING)

    try:
        if credential_grants.current() is not None and isinstance(
            tool_cfg, configs.VardrGateConfig
        ):
            handlers.check_gate_case(tool_cfg.test_case, engagement_id)
        if ordinary_request is not None and isinstance(client, controlled_jobs.OwnedClient):
            if record is None:
                raise ValueError("The selected request requires an original journal run")
            claimed = client.claim_job(
                job_id, selected_request=(*ordinary_request[:2], record.run_id)
            )
        elif ordinary_request is not None:
            claimed = client.claim_job(
                job_id, ordinary_evidence=claim_evidence, ordinary_request=ordinary_request[:2]
            )
        else:
            claimed = client.claim_job(
                job_id,
                **cast(
                    dict[str, Any],
                    {"ordinary_evidence": claim_evidence} if claim_evidence is not None else {},
                ),
            )
    except credential_grants.GrantError as e:
        finish(Phase.FAILED, "not_claimed", errors.FailureCategory.INVALID_CONFIG, str(e))
        _emit(client, job_id, "blocked", str(e))
        return
    except errors.StopWorkError as e:
        # The operator's own halt switch. Never presented as a claim failure,
        # and never silently retried; execute_pending_jobs skips the engagement's
        # remaining jobs for the rest of the run.
        con.print(
            "[bold red]STOP-WORK — not running this job.[/bold red] "
            f"{redaction.redact_rich_text(str(e))}"
        )
        _emit(client, job_id, "blocked", f"stop-work engaged: {redaction.redact_text(str(e))}")
        finish(Phase.STOP_WORK, "not_claimed", errors.FailureCategory.STOP_WORK, str(e))
        raise
    except errors.ClaimRace as e:
        # Expected and benign: the job belongs to whoever won. Leave it pending
        # for them; marking it failed would destroy another runner's work.
        con.print(f"[dim]Skipping — {redaction.redact_rich_text(str(e))}[/dim]")
        finish(Phase.SKIPPED, "claim_race", errors.FailureCategory.CLAIM_RACE, str(e))
        if ordinary_request is not None:
            raise typer.Exit(1) from None
        return
    except errors.RunnerError as e:
        con.print(
            f"[red]Could not claim job ({e.category.value}):[/red] "
            f"{redaction.redact_rich_text(str(e))}"
        )
        finish(Phase.FAILED, "claim_failed", e.category, str(e))
        if ordinary_request is not None:
            raise typer.Exit(1) from None
        return
    except Exception as e:
        # Batch boundary: an unclassified claim failure must not abort the rest of
        # the run or wrongly mark another runner's job failed. Logged for triage.
        safe = redaction.redact_exception(e)
        logging.warning("Unclassified claim failure for job %s: %s", job_id, safe)
        con.print(
            f"[red]Could not claim job ({errors.FailureCategory.UNKNOWN.value}):[/red] "
            f"{redaction.redact_rich_exception(e)}"
        )
        finish(
            Phase.FAILED,
            "claim_failed",
            errors.FailureCategory.UNKNOWN,
            redaction.redact_exception(e),
        )
        if ordinary_request is not None:
            raise typer.Exit(1) from None
        return

    try:
        upload_token = api.claim_upload_token(claimed)
    except ValueError:
        reason = (
            "backend returned an invalid claim upload capability; "
            "operator must resolve the running job in Map"
        )
        con.print(f"[red]Job blocked:[/red] {reason}")
        finish(
            Phase.INTERRUPTED,
            "operator_action_required",
            errors.FailureCategory.INVALID_CONFIG,
            reason,
        )
        return
    if upload_token and journal_store is not None and record is not None:
        record = journal_store.mark_claim_token_required(record.run_id)
    client.bind_job_upload_token(job_id, upload_token)

    if journal_store is not None and record is not None:
        record = journal_store.transition(
            record.run_id,
            Phase.CLAIMED,
            claimed_at=utc_now(),
        )
        if claim_evidence is not None and upload_token:
            _retain_plain_claim_evidence(claimed, claim_evidence, record, journal_store)

    if ordinary_request is not None and isinstance(client, controlled_jobs.OwnedClient):
        assert journal_store is not None and record is not None
        try:
            client.retain_selected_association(
                record, journal_store, ordinary_request[2], claimed.get("ordinary_execution")
            )
        except (ValueError, JournalError, sqlite3.Error):
            con.print(
                "[red]The original execution association could not be retained. No tool was started.[/red]"
            )
            try:
                client.finalize_stop("uncertain")
            except Exception:
                logging.warning("Execution uncertainty could not be delivered to Map")
            raise typer.Exit(1) from None

    if recovery_context is not None:
        try:
            if (
                not isinstance(client, controlled_jobs.OwnedClient)
                or record is None
                or journal_store is None
            ):
                raise ValueError("Owned execution and local journal required for evidence recovery")
            client.associate_ordinary_recovery(record, recovery_context, journal_store)
        except Exception:
            reason = "Ordinary evidence association could not be recorded"
            try:
                _fail_job(client, con, job_id, reason)
            finally:
                finish(Phase.FAILED, "failed", errors.FailureCategory.INVALID_CONFIG, reason)
            return

    if not targets:
        con.print("[yellow]No targets resolved — marking job done.[/yellow]")
        if journal_store is not None and record is not None:
            record = journal_store.transition(record.run_id, Phase.FINALIZING)
        _complete_done(client, job_id, "no targets resolved")
        finish(Phase.DONE, "done")
        return

    if tool_type == "vardrgate_api_test" and isinstance(claimed, dict):
        claimed_config = claimed.get("config")
        if isinstance(claimed_config, dict) and "test_case" in claimed_config:
            if claimed_config["test_case"] != cfg.get("test_case"):
                fail(
                    errors.FailureCategory.INVALID_CONFIG,
                    "test case changed between polling and claim; review and queue a new job",
                )
                return

    if credential_grants.current() is not None and isinstance(tool_cfg, configs.VardrGateConfig):
        try:
            handlers.check_gate_case(tool_cfg.test_case, engagement_id)
        except credential_grants.GrantError as exc:
            fail(errors.FailureCategory.INVALID_CONFIG, str(exc))
            return

    # Advisory findings from the backend's policy evaluation. Shown before any
    # tool runs so the operator sees them while they can still intervene; they
    # do not block, by design (ADR 0001 amendment).
    warnings = policy.parse_warnings(claimed)
    if warnings:
        if journal_store is not None and record is not None:
            record = journal_store.transition(
                record.run_id,
                Phase.CLAIMED,
                warnings_json=json.dumps(redaction.redact([w.__dict__ for w in warnings])),
            )
        for line in policy.format_warnings(warnings):
            con.print(line)
        _emit(client, job_id, "policy_warning", policy.summarize(warnings))
        if policy.has_stop_work(warnings):
            reason = next(w.describe() for w in warnings if w.reason == "stop_work_active")
            safe_reason = redaction.redact_text(reason)
            con.print(
                "[bold red]STOP-WORK — not running this job.[/bold red] "
                f"{redaction.redact_rich_text(reason)}"
            )
            _emit(client, job_id, "blocked", safe_reason)
            # A warning arrives only after a successful claim, so release the
            # job back to pending before halting. Otherwise it would remain
            # stuck in running even though no subprocess started.
            try:
                client.complete_job(job_id, "pending")
            except Exception as release_error:
                logging.warning(
                    "Failed to release stop-work job %s: %s",
                    job_id,
                    redaction.redact_exception(release_error),
                )
            finish(
                Phase.STOP_WORK,
                "released",
                errors.FailureCategory.STOP_WORK,
                safe_reason,
            )
            raise errors.StopWorkError(safe_reason, reason="stop_work_active")

    _emit(client, job_id, "started", f"claimed job · {len(targets)} target(s) from {target_src}")
    _emit(client, job_id, "targets_resolved", f"{len(targets)} target(s) from {target_src}")

    run_dir = _make_run_dir()
    if journal_store is not None and record is not None:
        record = journal_store.transition(
            record.run_id,
            Phase.EXECUTING,
            run_dir=str(run_dir),
            last_event="tool execution started",
        )
    label = redaction.redact_text(str(handler.running_label(targets, tool_cfg)))
    stage = Phase.EXECUTING
    monitor: AbstractContextManager = nullcontext()
    if isinstance(client, controlled_jobs.OwnedClient):
        assert journal_store is not None and record is not None
        monitored_id = record.run_id
        monitor = client.monitor(lambda: journal_store.stop_requested(monitored_id))
    execution = ExitStack()
    try:
        execution.enter_context(resources.report_limit(limits.max_artifact_bytes))
        execution.enter_context(monitor)
        con.print(f"Running {redaction.redact_rich_text(label)}…")
        _emit(client, job_id, "running", f"running {label}")
        if journal_store is not None and record is not None:
            run_id = record.run_id

            def record_pid(pid: int) -> None:
                journal_store.transition(run_id, Phase.EXECUTING, pid=pid)

            with runner.observe_process(record_pid):
                output = handler.execute(
                    targets,
                    run_dir,
                    tool_cfg,
                    **({"request_guard": target_guard} if target_guard is not None else {}),
                )
        else:
            output = handler.execute(
                targets,
                run_dir,
                tool_cfg,
                **({"request_guard": target_guard} if target_guard is not None else {}),
            )

        if output is None or not output.exists() or output.stat().st_size == 0:
            con.print("[yellow]No output produced — nothing to upload.[/yellow]")
            if journal_store is not None and record is not None:
                record = journal_store.transition(
                    record.run_id, Phase.FINALIZING, pid=None, last_event="no artifact produced"
                )
            _complete_done(client, job_id, f"{tool_type} produced no output")
            finish(Phase.DONE, "done")
            return

        resources.enforce_artifact(output, limits.max_artifact_bytes)

        if journal_store is not None and record is not None:
            record = journal_store.attach_artifact(record.run_id, output)
            stage = Phase.ARTIFACT_READY
        con.print("Uploading results…")
        if journal_store is not None and record is not None:
            record = journal_store.transition(
                record.run_id,
                Phase.UPLOADING,
                pid=None,
                upload_state="in_progress",
                last_event="artifact upload started",
            )
            stage = Phase.UPLOADING
        try:
            summary = handler.upload(client, engagement_id, output, job_id=job_id)
        except Exception as upload_error:
            if journal_store is not None and record is not None:
                try:
                    journal_store.transition(
                        record.run_id,
                        Phase.UPLOADING,
                        upload_state=_upload_failure_state(upload_error),
                    )
                except (JournalError, sqlite3.Error):
                    logging.warning("Ordinary upload evidence could not be retained locally")
            raise
        completion_error = handler.completion_error(output)
        safe_summary = redaction.redact_text(str(summary))
        if not completion_error:
            con.print(f"[green]Done.[/green] {redaction.redact_rich_text(safe_summary)}")
        _emit(client, job_id, "uploaded", safe_summary)
        if journal_store is not None and record is not None:
            record = journal_store.transition(
                record.run_id,
                Phase.FINALIZING,
                upload_state="succeeded",
                last_event=safe_summary,
                failure_reason=completion_error,
                failure_category=errors.FailureCategory.TOOL_FAILED.value
                if completion_error
                else None,
            )
            stage = Phase.FINALIZING
        if completion_error:
            _fail_job(client, con, job_id, completion_error)
            finish(Phase.FAILED, "failed", errors.FailureCategory.TOOL_FAILED, completion_error)
            return
        _complete_done(client, job_id)
        finish(Phase.DONE, "done")
    except execution_control.ExecutionStopped as e:
        # A partial scanner report is retained locally, never promoted/uploaded
        # as a completed assessment. Uncertain termination keeps the fence open.
        tool_failure = str(e) in {
            "tool_timeout",
            "descendants_after_tool_exit",
            "post_creation_permission_failure",
            "authorization_deadline",
        }
        owned = isinstance(client, controlled_jobs.OwnedClient)
        bound_stop = recovery_context is not None or ordinary_request is not None
        confirmed = e.tree_drained if owned else e.confirmed is True
        outcome = ("failed" if tool_failure else "cancelled") if confirmed else "uncertain"
        retained_stop = False
        stop_receipt = None
        if confirmed and owned and journal_store is not None and record is not None:
            try:
                stop_receipt = journal_store.record_ordinary_stop(
                    record.run_id, outcome=outcome, reason=str(e), bind_association=bound_stop
                )
            except (JournalError, sqlite3.Error):
                logging.warning("Confirmed local stop evidence could not be retained")
                if bound_stop:
                    confirmed, outcome = False, "uncertain"
            else:
                retained_stop = True

        acknowledged = False
        if isinstance(client, controlled_jobs.OwnedClient):
            try:
                client.finalize_stop(outcome, stop=stop_receipt)
                if retained_stop and journal_store is not None and record is not None:
                    journal_store.acknowledge_ordinary_stop(
                        record.run_id, outcome=outcome, receipt=stop_receipt
                    )
                    acknowledged = True
            except Exception:
                logging.warning("Controlled execution finalization is unacknowledged")
        if journal_store is not None and record is not None:
            latest = journal_store.get(record.run_id) or record
            journal_store.transition(
                record.run_id,
                latest.phase,
                pid=None if confirmed and (not owned or retained_stop) else latest.pid or e.pid,
                status=outcome,
                last_event=str(e),
                failure_reason=str(e),
            )
            if acknowledged:
                category = errors.FailureCategory.STOP_WORK
                if tool_failure:
                    category = (
                        errors.FailureCategory.TOOL_TIMEOUT
                        if str(e) in {"tool_timeout", "authorization_deadline"}
                        else errors.FailureCategory.TOOL_FAILED
                    )
                finish(
                    Phase.FAILED if tool_failure else Phase.INTERRUPTED, outcome, category, str(e)
                )
        if owned and confirmed and not acknowledged:
            con.print(
                "[yellow]Local termination confirmed. Map acknowledgment is unverified.[/yellow]"
            )
        con.print(f"[yellow]Execution {outcome}; partial files retained.[/yellow]")
    except resources.ResourceLimitError as e:
        _fail_job(client, con, job_id, str(e))
        finish(Phase.FAILED, "failed", errors.FailureCategory.ARTIFACT_LIMIT, str(e))
    except runner.ToolTimeout as e:
        _fail_job(client, con, job_id, str(e))
        finish(Phase.FAILED, "failed", errors.FailureCategory.TOOL_TIMEOUT, str(e))
    except Exception as e:
        _fail_job(client, con, job_id, str(e))
        category = (
            errors.FailureCategory.UPLOAD_FAILED
            if stage in {Phase.ARTIFACT_READY, Phase.UPLOADING, Phase.FINALIZING}
            else errors.FailureCategory.TOOL_FAILED
        )
        finish(Phase.FAILED, "failed", category, str(e))
    finally:
        execution.close()


def execute_pending_jobs(
    client: api.VardrMapClient,
    con: Console,
    yes: bool = True,
    *,
    journal_store: Journal | None = None,
    backend_url: str | None = None,
    limits: resources.RunnerLimits = resources.DEFAULT_LIMITS,
    client_factory: Callable[[], api.VardrMapClient] | None = None,
    controlled: bool = False,
    expiring_grants: bool = False,
    concurrency_budget: bool = False,
    target_budget: bool = False,
    duration_budget: int | None = None,
    recovery_context: ordinary_recovery.Context | None = None,
) -> int:
    """Claim and execute all pending jobs. Returns the number of jobs found.

    An engagement whose stop-work switch refuses a claim has its remaining jobs skipped for
    the rest of this run, so one halt is reported once instead of once per job. The next
    `jobs run` asks again, which is how lifting stop-work takes effect.
    """
    _require_duration_control(duration_budget, controlled)
    binding = egress_context.require()
    jobs_list = (
        client.pending_jobs(job_id=binding.job_id) if binding.job_id else client.pending_jobs()
    )
    if binding.job_id is not None:
        jobs_list = [
            job for job in jobs_list if isinstance(job, dict) and job.get("id") == binding.job_id
        ]
        if len(jobs_list) > 1:
            raise egress_context.GuardError("duplicate pending job for this destination grant")
    if not jobs_list:
        return 0

    blocked: set[str] = set()
    blocked_lock = threading.Lock()

    con.print(
        f"Found [bold]{len(jobs_list)}[/bold] pending job(s) · "
        f"concurrency {limits.max_concurrent_jobs}."
    )

    def execute_group(group: list[dict], worker_client: api.VardrMapClient) -> None:
        for job in group:
            execute_job(job, worker_client)

    def execute_job(job: dict, worker_client: api.VardrMapClient) -> None:
        engagement_id = str(job.get("engagement_id") or "")
        with blocked_lock:
            halted = bool(engagement_id) and engagement_id in blocked
        if halted:
            con.print(
                f"[dim]Skipping job {redaction.redact_rich_text(str(job.get('id', ''))[:8])}… — "
                f"stop-work is engaged for engagement {redaction.redact_rich_text(engagement_id)}."
                "[/dim]"
            )
            return
        try:
            _execute_one(
                worker_client,
                con,
                job,
                yes,
                journal_store=journal_store,
                backend_url=backend_url,
                limits=limits,
                **cast(
                    dict[str, Any],
                    {
                        **({"controlled": True} if controlled else {}),
                        **({"expiring_grants": True} if expiring_grants else {}),
                        **({"concurrency_budget": True} if concurrency_budget else {}),
                        **({"target_budget": True} if target_budget else {}),
                        **(
                            {"recovery_context": recovery_context}
                            if recovery_context is not None
                            else {}
                        ),
                        **(
                            {"duration_budget": duration_budget}
                            if duration_budget is not None
                            else {}
                        ),
                    },
                ),
            )
        except errors.StopWorkError:
            # Reported already by _execute_one. Don't claim this engagement's other
            # jobs only to have each refused the same way.
            if engagement_id:
                with blocked_lock:
                    blocked.add(engagement_id)
            con.print("[yellow]Skipping this engagement's remaining jobs in this run.[/yellow]")
        finally:
            worker_client.clear_job_upload_token(str(job.get("id") or ""))

    groups: dict[str, list[dict]] = {}
    for index, job in enumerate(jobs_list):
        if not isinstance(job, dict):
            con.print("[red]Skipping malformed job:[/red] expected a job object.")
            continue
        engagement = str(job.get("engagement_id") or "")
        key = engagement or f"__unscoped_{index}"
        groups.setdefault(key, []).append(job)

    workers = min(limits.max_concurrent_jobs, len(groups))
    if workers <= 1:
        for group in groups.values():
            execute_group(group, client)
    else:
        if client_factory is None:
            raise resources.ResourceLimitError(
                "concurrent execution requires an isolated API client factory"
            )
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="vardrrunner-job") as pool:
            futures = [
                pool.submit(execute_group, group, client_factory()) for group in groups.values()
            ]
            for future in futures:
                future.result()
    return len(jobs_list)


def _read_request(
    client: api.VardrMapClient,
    path: str,
    requested_at: str,
    job_id: str,
    *,
    dashboard_target: str | list[str] | None = None,
) -> dict:
    response = client.ordinary_request(path, requested_at)
    job = response.get("job") if isinstance(response, dict) else None
    if not isinstance(job, dict) or response.get("request_id") != ordinary_recovery.request_id(
        job_id
    ):
        raise errors.RunnerError("The selected request is unavailable. Refresh Jobs and reopen it.")
    if dashboard_target is not None and (
        response.get("dashboard_authority") != "dashboard-tools/2"
        or response.get(
            "dashboard_targets" if isinstance(dashboard_target, list) else "dashboard_target"
        )
        != dashboard_target
    ):
        raise errors.RunnerError("Dashboard authorization changed or unavailable")
    if not job.get("engagement_id") and job.get("program_id"):
        job = {**job, "engagement_id": job["program_id"]}
    return job


def _request_has_terminal() -> bool:
    return sys.stdin.isatty() and console.is_terminal


def run_request(job_id: str, engagement_id: str, binding: str, requested_at: str) -> None:
    """Require terminal consent, or a server-verified exact dashboard authority."""
    try:
        guard = egress_context.require()
        url, key = config.require_auth()
        delegated = bool(re.fullmatch(r"vmap_dashboard_[A-Za-z0-9_-]{43}", key))
        if (
            str(UUID(job_id)) != job_id
            or str(UUID(engagement_id)) != engagement_id
            or not re.fullmatch(r"[0-9a-f]{64}", binding)
            or len(requested_at) > 32
            or guard.job_id not in (None, job_id)
            or (not delegated and not _request_has_terminal())
        ):
            raise ValueError("Invalid local request")
        if config.url_origin(url) != guard.origin:
            raise ValueError("The request is bound to another installation endpoint")
        path = f"/engagements/{engagement_id}/jobs/{job_id}/ordinary-launch/{binding}"
        client = api.VardrMapClient(url, key, retries=0)
        dashboard_target = None
        if delegated:
            response = client.ordinary_request(path, requested_at)
            if (
                not isinstance(response, dict)
                or response.get("dashboard_authority") != "dashboard-tools/2"
                or not execution_control.available()
            ):
                raise ValueError("Server dashboard authority and controlled runtime required")
            dashboard_target = response.get("dashboard_targets", response.get("dashboard_target"))
            selected = (
                dashboard_target if isinstance(dashboard_target, list) else [dashboard_target]
            )
            if (
                not selected
                or len(selected) > 500
                or any(
                    not isinstance(value, str)
                    or len(value) > 2048
                    or not value
                    or any(ord(char) < 33 or ord(char) == 127 for char in value)
                    for value in selected
                )
            ):
                raise ValueError("Invalid dashboard target")
        job = _read_request(client, path, requested_at, job_id, dashboard_target=dashboard_target)
        if (
            job.get("id") != job_id
            or job.get("engagement_id") != engagement_id
            or job.get("program_id") != engagement_id
            or job.get("status") != "pending"
            or job.get("authorization_contract_required")
            or (
                delegated
                and (
                    job.get("tool_type") not in handlers.REGISTRY
                    or job.get("target_source") not in {"scope", "recon"}
                    or not isinstance(job.get("config"), dict)
                )
            )
        ):
            raise ValueError("The selected job is no longer available")
        limits = resources.load_limits()
        console.print(f"Request {ordinary_recovery.request_id(job_id)} for job {job_id}.")
        console.print(f"Engagement {engagement_id}, installation {binding[:12]}.")
        _execute_one(
            client,
            console,
            job,
            delegated,
            limits=limits,
            controlled=delegated or job.get("tool_type") != "ffuf",
            ordinary_request=(path, requested_at, binding),
            dashboard_target=dashboard_target,
        )
    except (
        errors.RunnerError,
        egress_context.GuardError,
        resources.ResourceLimitError,
        requests.RequestException,
        ValueError,
    ):
        console.print(
            "[red]The local request could not proceed. Refresh Jobs and verify the installation and Runner key.[/red]"
        )
        raise typer.Exit(1) from None


def run_jobs(
    yes: bool = False,
    *,
    controlled: bool = False,
    expiring_grants: bool = False,
    concurrency_budget: bool = False,
    target_budget: bool = False,
    duration_budget: int | None = None,
    request_ordinary_recovery: bool = False,
) -> None:
    """Claim and execute all pending jobs for the authenticated user."""
    if concurrency_budget and not controlled:
        console.print("[red]--concurrency-budget requires --controlled.[/red]")
        raise typer.Exit(2)
    if target_budget and not controlled:
        console.print("[red]--target-budget requires --controlled.[/red]")
        raise typer.Exit(2)
    if duration_budget is not None and (
        not controlled or type(duration_budget) is not int or not 1 <= duration_budget <= 86400
    ):
        console.print("[red]--duration-budget requires --controlled and 1–86400 seconds.[/red]")
        raise typer.Exit(2)
    try:
        binding = egress_context.require()
    except egress_context.GuardError as exc:
        console.print(f"[red]Jobs blocked:[/red] {exc}")
        raise typer.Exit(1) from exc
    recovery_context = None
    if request_ordinary_recovery:
        if not execution_control.available():
            console.print(
                "[red]Ordinary evidence association is unavailable without controlled process-tree ownership.[/red]"
            )
            raise typer.Exit(2)
        try:
            recovery_context = ordinary_recovery.load(
                binding.job_id, controlled=controlled, yes=yes
            )
        except (OSError, ValueError):
            console.print(
                "[red]Ordinary evidence recovery needs an unexpired local review and exact selected job.[/red]"
            )
            raise typer.Exit(2) from None
    report = send_heartbeat(quiet=True)
    if isinstance(report, compatibility.CompatibilityReport) and not report.compatible:
        console.print(
            "[red]Jobs blocked by backend compatibility policy:[/red] "
            f"{redaction.redact_rich_text('; '.join(report.messages))}"
        )
        raise typer.Exit(1)
    url, key = config.require_auth()
    client = api.VardrMapClient(url, key)
    journal_store = Journal(config.journal_file())
    try:
        limits = resources.load_limits()
    except resources.ResourceLimitError as exc:
        console.print(
            f"[red]Invalid runner resource policy:[/red] {redaction.redact_rich_exception(exc)}"
        )
        raise typer.Exit(1) from exc
    previous = journal_store.active_for_job(binding.job_id) if binding.job_id else None
    reconcile(journal_store, client, url, console, job_id=binding.job_id)
    if previous is not None and previous.command_profile.get("controlled") is True:
        # A selected restart may reconcile the original run even if Map still lists it as pending.
        return
    executed = execute_pending_jobs(
        client,
        console,
        yes=yes,
        journal_store=journal_store,
        backend_url=url,
        limits=limits,
        client_factory=lambda: api.VardrMapClient(url, key),
        **cast(
            dict[str, Any],
            {
                **({"controlled": True} if controlled else {}),
                **({"expiring_grants": True} if expiring_grants else {}),
                **({"concurrency_budget": True} if concurrency_budget else {}),
                **({"target_budget": True} if target_budget else {}),
                **({"recovery_context": recovery_context} if recovery_context is not None else {}),
                **({"duration_budget": duration_budget} if duration_budget is not None else {}),
            },
        ),
    )
    if executed == 0:
        console.print("[dim]No pending jobs.[/dim]")
        raise typer.Exit(0)


def stop_job(run_id: str) -> None:
    """Request local emergency stop; the owning invocation confirms termination."""
    Journal(config.journal_file()).request_stop(run_id)
    console.print("Local stop requested; termination is not yet confirmed.")
