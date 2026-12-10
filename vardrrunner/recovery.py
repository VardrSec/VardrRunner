"""Crash reconciliation for journaled backend jobs.

Recovery is deliberately conservative around non-idempotent uploads. Work that
was definitely not uploaded can resume from its artifact; an upload whose
response was lost is never repeated automatically.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import requests
from rich.console import Console

from vardrrunner import api, errors, handlers, ordinary_recovery, redaction, resources
from vardrrunner.journal import Journal, JournalError, Phase, RunRecord, normalize_backend_url


@dataclass(frozen=True)
class ReconciliationResult:
    examined: int = 0
    recovered: int = 0
    failed: int = 0
    deferred: int = 0
    foreign_backend: int = 0


_ARTIFACT_NAMES = {
    "httpx": "httpx.jsonl",
    "nuclei": "nuclei.jsonl",
    "nmap": "nmap.xml",
    "subfinder": "subfinder_httpx.jsonl",
    "dnsx": "dnsx_httpx.jsonl",
    "naabu": "naabu.json",
    "vardrgate_api_test": "vardrgate_result.json",
}


def process_alive(pid: int | None) -> bool:
    """Return whether ``pid`` exists without signaling it on Windows."""
    if not pid or pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        still_active = 259
        process_query_limited_information = 0x1000
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(process_query_limited_information, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == still_active
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _artifact_for(record: RunRecord) -> Path | None:
    if record.artifact_path:
        candidate = Path(record.artifact_path)
    elif record.run_dir and record.tool in _ARTIFACT_NAMES:
        candidate = Path(record.run_dir) / _ARTIFACT_NAMES[record.tool]
    else:
        return None
    try:
        return candidate if candidate.is_file() and candidate.stat().st_size > 0 else None
    except OSError:
        return None


def _reconcile_ordinary_stop(store: Journal, client: api.VardrMapClient, record: RunRecord) -> bool:
    observation = record.command_profile.get("ordinary_stop")
    if not isinstance(observation, dict):
        return False
    stop = observation.get("receipt")
    outcome, reason = observation.get("outcome"), observation.get("reason")
    if (
        outcome not in ("cancelled", "failed")
        or not isinstance(reason, str)
        or not isinstance(stop, dict)
        or not ordinary_recovery.is_digest(stop.get("association_sha256"))
        or stop
        != {
            "run_id": record.run_id,
            "association_sha256": stop["association_sha256"],
            "outcome": outcome,
            "reason": reason,
        }
    ):
        return False
    try:
        association = Journal.read_existing_ordinary_recovery(store.path, record.run_id)
        if association is None or association[1] != stop["association_sha256"]:
            return False
        if observation.get("acknowledged") is not True:
            reply = client.execution_status(record.job_id)
            if (
                not isinstance(reply, dict)
                or reply.get("job_id") != record.job_id
                or reply.get("origin") != record.backend_url
                or reply.get("state") != outcome
                or reply.get("stop") != stop
            ):
                return False
            store.acknowledge_ordinary_stop(record.run_id, outcome=outcome, receipt=stop)
        if outcome == "cancelled":
            phase, category = Phase.INTERRUPTED, errors.FailureCategory.STOP_WORK
        elif reason in {"tool_timeout", "authorization_deadline"}:
            phase, category = Phase.FAILED, errors.FailureCategory.TOOL_TIMEOUT
        else:
            phase, category = Phase.FAILED, errors.FailureCategory.TOOL_FAILED
        store.finish(
            record.run_id,
            phase,
            status=outcome,
            failure_category=category.value,
            failure_reason=reason,
        )
        return True
    except Exception:
        # A missing read-back or an unavailable journal leaves the original fence intact.
        return False


def _claim_token_refused(exc: Exception) -> bool:
    if isinstance(exc, errors.RunnerError):
        return exc.reason == "job_claim_token_required"
    if not isinstance(exc, requests.HTTPError):
        return False
    response = exc.response
    if response is None or response.status_code != 403:
        return False
    try:
        body = response.json()
    except ValueError:
        return False
    detail = body.get("detail") if isinstance(body, dict) else None
    return isinstance(detail, dict) and detail.get("reason") == "job_claim_token_required"


def _operator_action_required(store: Journal, record: RunRecord) -> str:
    reason = (
        "claim upload capability lost after runner interruption; "
        "operator must resolve the running job in Map"
    )
    store.finish(
        record.run_id,
        Phase.INTERRUPTED,
        status="operator_action_required",
        failure_category=errors.FailureCategory.UPLOAD_FAILED.value,
        failure_reason=reason,
    )
    return reason


def _fail_claimed(
    store: Journal,
    client: api.VardrMapClient,
    record: RunRecord,
    category: errors.FailureCategory,
    reason: str,
) -> bool:
    safe = redaction.redact_text(reason)[:500]
    try:
        client.complete_job(record.job_id, "failed", error=safe)
    except Exception as exc:
        if _claim_token_refused(exc):
            _operator_action_required(store, record)
            return True
        store.transition(
            record.run_id,
            record.phase,
            last_event=f"reconciliation deferred: {redaction.redact_exception(exc)}",
        )
        return False
    store.finish(
        record.run_id,
        Phase.INTERRUPTED,
        status="failed",
        failure_category=category.value,
        failure_reason=safe,
    )
    return True


def _resume_artifact(
    store: Journal,
    client: api.VardrMapClient,
    record: RunRecord,
    artifact: Path,
) -> bool:
    handler = handlers.REGISTRY.get(record.tool)
    if handler is None:
        return _fail_claimed(
            store,
            client,
            record,
            errors.FailureCategory.UNSUPPORTED_JOB,
            f"cannot recover unsupported tool {record.tool!r}",
        )
    try:
        resources.enforce_artifact(artifact, resources.report_byte_limit())
    except resources.ResourceLimitError as exc:
        return _fail_claimed(store, client, record, errors.FailureCategory.ARTIFACT_LIMIT, str(exc))
    current = record
    if current.phase == Phase.EXECUTING:
        current = store.attach_artifact(current.run_id, artifact)
    current = store.transition(
        current.run_id,
        Phase.UPLOADING,
        upload_state="in_progress",
        last_event="reconciliation upload started",
    )
    try:
        handler.upload(client, current.engagement_id, artifact, job_id=current.job_id)
        completion_error = handler.completion_error(artifact)
    except Exception as exc:
        if _claim_token_refused(exc):
            _operator_action_required(store, current)
            return True
        # The request may have reached the backend. Keep the ambiguous UPLOADING
        # phase so the next pass refuses to duplicate it.
        store.transition(
            current.run_id,
            Phase.UPLOADING,
            upload_state="outcome_unknown",
            last_event=f"upload outcome unknown: {redaction.redact_exception(exc)}",
        )
        return False
    store.transition(
        current.run_id,
        Phase.FINALIZING,
        upload_state="succeeded",
        last_event="reconciliation upload succeeded",
        failure_reason=completion_error,
        failure_category=errors.FailureCategory.TOOL_FAILED.value if completion_error else None,
    )
    if completion_error:
        return _fail_claimed(
            store,
            client,
            store.get(current.run_id) or current,
            errors.FailureCategory.TOOL_FAILED,
            completion_error,
        )
    try:
        client.complete_job(current.job_id, "done")
    except Exception as exc:
        if _claim_token_refused(exc):
            _operator_action_required(store, current)
            return True
        store.transition(
            current.run_id,
            Phase.FINALIZING,
            last_event=f"finalization deferred: {redaction.redact_exception(exc)}",
        )
        return False
    store.finish(current.run_id, Phase.DONE, status="done")
    return True


def reconcile(
    store: Journal,
    client: api.VardrMapClient,
    backend_url: str,
    console: Console | None = None,
    *,
    job_id: str | None = None,
) -> ReconciliationResult:
    """Reconcile every unfinished run belonging to the configured backend."""
    counts = {"examined": 0, "recovered": 0, "failed": 0, "deferred": 0, "foreign": 0}
    expected_backend = normalize_backend_url(backend_url)
    for record in store.unfinished():
        if job_id is not None and record.job_id != job_id:
            continue
        counts["examined"] += 1
        if record.command_profile.get("standalone_profile") == "gate-fixed-http/1":
            # Local signed permission cannot become a Map upload or replay.
            counts["deferred"] += 1
            continue
        if record.backend_url != expected_backend:
            counts["foreign"] += 1
            continue
        if record.command_profile.get("controlled") is True:
            if _reconcile_ordinary_stop(store, client, record):
                counts["recovered"] += 1
            else:
                counts["deferred"] += 1
            continue
        if record.command_profile.get("claim_token_required") is True:
            if record.phase == Phase.EXECUTING and process_alive(record.pid):
                counts["deferred"] += 1
                continue
            # The bearer lived only in the previous process. Scanner tools
            # share our UID, so persisting it beside artifacts is unsafe.
            reason = _operator_action_required(store, record)
            if console:
                console.print(f"[yellow]Job {record.job_id}: {reason}.[/yellow]")
            counts["failed"] += 1
            continue
        try:
            managed = record.command_profile.get(
                "managed_profile"
            ) == "managed-claim/1" or store.managed_claim_exists(record.run_id)
        except JournalError:
            counts["deferred"] += 1
            continue
        if managed or record.command_profile.get("grant_policy") == "expiring/1":
            # Managed and expiring grant launch proof cannot be reconstructed
            # from a partial artifact. Never promote these through legacy recovery.
            counts["deferred"] += 1
            continue
        if record.phase in {Phase.DISCOVERED, Phase.VALIDATING, Phase.TARGETS_RESOLVED}:
            store.finish(
                record.run_id,
                Phase.INTERRUPTED,
                status="not_claimed",
                failure_category=errors.FailureCategory.UNKNOWN.value,
                failure_reason="runner stopped before claiming the job",
            )
            counts["failed"] += 1
            continue
        if record.phase == Phase.EXECUTING and process_alive(record.pid):
            counts["deferred"] += 1
            continue
        if record.phase in {Phase.EXECUTING, Phase.ARTIFACT_READY}:
            artifact = _artifact_for(record)
            if artifact:
                if _resume_artifact(store, client, record, artifact):
                    resolved = store.get(record.run_id)
                    if resolved and resolved.phase == Phase.DONE:
                        counts["recovered"] += 1
                    else:
                        counts["failed"] += 1
                else:
                    counts["deferred"] += 1
            elif _fail_claimed(
                store,
                client,
                record,
                errors.FailureCategory.TOOL_FAILED,
                "runner stopped before producing a recoverable artifact",
            ):
                counts["failed"] += 1
            else:
                counts["deferred"] += 1
            continue
        if record.phase == Phase.FINALIZING:
            if record.failure_reason:
                if _fail_claimed(
                    store, client, record, errors.FailureCategory.TOOL_FAILED, record.failure_reason
                ):
                    counts["failed"] += 1
                else:
                    counts["deferred"] += 1
                continue
            try:
                client.complete_job(record.job_id, "done")
            except Exception as exc:
                if _claim_token_refused(exc):
                    reason = _operator_action_required(store, record)
                    if console:
                        console.print(f"[yellow]Job {record.job_id}: {reason}.[/yellow]")
                    counts["failed"] += 1
                    continue
                store.transition(
                    record.run_id,
                    Phase.FINALIZING,
                    last_event=f"finalization deferred: {redaction.redact_exception(exc)}",
                )
                counts["deferred"] += 1
            else:
                store.finish(record.run_id, Phase.DONE, status="done")
                counts["recovered"] += 1
            continue
        category = (
            errors.FailureCategory.UPLOAD_FAILED
            if record.phase == Phase.UPLOADING
            else errors.FailureCategory.UNKNOWN
        )
        reason = (
            "upload outcome is unknown after runner interruption; automatic replay was refused"
            if record.phase == Phase.UPLOADING
            else "runner stopped while claiming the job"
        )
        if _fail_claimed(store, client, record, category, reason):
            counts["failed"] += 1
        else:
            counts["deferred"] += 1
    result = ReconciliationResult(
        examined=counts["examined"],
        recovered=counts["recovered"],
        failed=counts["failed"],
        deferred=counts["deferred"],
        foreign_backend=counts["foreign"],
    )
    if console and result.examined:
        console.print(
            "[dim]Reconciliation: "
            f"{result.recovered} recovered, {result.failed} closed, "
            f"{result.deferred} deferred, {result.foreign_backend} other backend.[/dim]"
        )
    return result
