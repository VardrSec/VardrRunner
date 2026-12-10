"""Owned control facade for explicit jobs run --controlled (no polling worker)."""

from __future__ import annotations

import logging
import threading
import time
from contextlib import contextmanager
from typing import Any

import requests

from vardrrunner import (
    api,
    errors,
    execution_control,
    identity,
    launch_guard,
    ordinary_recovery,
    target_budget,
)


class OwnedClient:
    def __init__(
        self,
        client: api.VardrMapClient,
        *,
        concurrency_budget: bool = False,
        duration_seconds: int | None = None,
    ):
        if duration_seconds is not None and (
            type(duration_seconds) is not int or not 1 <= duration_seconds <= 86400
        ):
            raise ValueError("finite duration allocation required")
        self.client = client
        self.duration_seconds = duration_seconds
        self.concurrency_budget = concurrency_budget
        self.base = client.base
        self.binding: dict = {}
        self.payload: dict = {}
        self.started = 0.0
        self._claim_attempted = False
        self._claim_lock = threading.Lock()
        self._selected_request = False
        self._monitor_attempted = False
        self.control: execution_control.Control | None = None
        self.target_binding: dict | None = None

    def __getattr__(self, name):
        return getattr(self.client, name)

    def claim_job(self, job_id: str, *, selected_request: tuple[str, str, str] | None = None):
        with self._claim_lock:
            if self._claim_attempted:
                raise ValueError("owned execution claim is single-use; no legacy fallback")
            self._claim_attempted = True
        runner_id = identity.load_or_create().runner_id
        self.started = time.monotonic()
        options: dict[str, Any] = {}
        if self.concurrency_budget:
            options["concurrency_budget"] = True
        if self.target_binding is not None:
            options["target_binding"] = self.target_binding
        if self.duration_seconds is not None:
            options["duration_seconds"] = self.duration_seconds
        if selected_request is not None:
            options["selected_request"] = selected_request
            self._selected_request = True
        claimed = self.client.claim_controlled(job_id, runner_id, **options)
        self.binding = {"job_id": job_id, "runner_id": runner_id, "origin": self.base}
        receipt = claimed.get("execution_control", {})
        if (
            any(receipt.get(k) != v for k, v in self.binding.items())
            or receipt.get("lease_seconds") != 10
            or not isinstance(receipt.get("token"), str)
            or len(receipt["token"]) < 32
            or (self.concurrency_budget and receipt.get("capacity_reserved") is not True)
            or (
                self.target_binding is not None
                and not target_budget.receipt_matches(
                    receipt.get("target_budget"), self.target_binding
                )
            )
            or (
                self.duration_seconds is not None
                and not _duration_matches(receipt.get("duration_budget"), self.duration_seconds)
            )
        ):
            raise ValueError("matching execution control capability required; no legacy fallback")
        self.payload = {"runner_id": runner_id, "origin": self.base, "token": receipt["token"]}
        return claimed

    def complete_job(self, job_id: str, status: str, error: str = ""):
        if not self.payload:
            return self.client.complete_job(job_id, status, error=error)
        if job_id != self.binding["job_id"]:
            raise ValueError("cross-job completion refused")
        if status == "done" and self.control is not None:
            reason = self.control.stop_reason()
            if reason:
                raise execution_control.ExecutionStopped(
                    reason, True, tree_drained=self.control.tree_drained
                )
        outcome = "completed" if status == "done" else "failed"
        return self.finalize(outcome)

    def associate_ordinary_recovery(self, run, context, journal):
        expected = {
            "job_id": self.binding["job_id"],
            "engagement_id": run.engagement_id,
            "binding": context.installation["binding"],
            "run_id": run.run_id,
        }
        reply = self.client.associate_ordinary_recovery(
            self.binding["job_id"],
            {**self.payload, "run_id": run.run_id, "installation": context.installation},
        )
        # Older Map releases return the original protected receipt without a request echo.
        if isinstance(reply, dict) and "request_id" in reply:
            expected["request_id"] = api.ordinary_request_id(self.binding["job_id"])
        self._retain_association(run, journal, expected, reply)

    def retain_selected_association(self, run, journal, binding, reply):
        expected = {
            "job_id": self.binding["job_id"],
            "engagement_id": run.engagement_id,
            "binding": binding,
            "run_id": run.run_id,
            "request_id": api.ordinary_request_id(self.binding["job_id"]),
        }
        self._retain_association(run, journal, expected, reply)

    def _retain_association(self, run, journal, expected, reply):
        if not isinstance(reply, dict):
            raise ValueError("Map returned a different Ordinary evidence association")
        digest = reply.get("association_sha256")
        if (
            set(reply) != set(expected) | {"association_sha256"}
            or any(reply[key] != value for key, value in expected.items())
            or not ordinary_recovery.is_digest(digest)
        ):
            raise ValueError("Map returned a different Ordinary evidence association")
        journal.record_ordinary_recovery(
            run.run_id,
            job_id=expected["job_id"],
            engagement_id=expected["engagement_id"],
            request_id=expected.get("request_id"),
            origin=self.base,
            installation_binding=expected["binding"],
            association_sha256=digest,
        )

    def finalize(self, outcome: str):
        return self.client.execution_control(
            self.binding["job_id"], {**self.payload, "outcome": outcome}, finish=True
        )

    def finalize_stop(self, outcome: str, *, stop: dict | None = None) -> None:
        """Read the acknowledgment to this invocation's existing Stop report."""
        if stop is None:
            receipt = self.finalize(outcome)
        else:
            payload = {**self.payload, "outcome": outcome, "stop": stop}
            waiting = False
            while True:
                try:
                    receipt = self.client.execution_control(
                        self.binding["job_id"], payload, finish=True
                    )
                    break
                except (requests.ConnectionError, requests.Timeout, errors.BackendUnavailable):
                    if not self._selected_request:
                        raise
                    if not waiting:
                        logging.warning(
                            "Local Stop recorded. Keep this terminal open until Map reconnects."
                        )
                        waiting = True
                    time.sleep(2)
        expected: dict[str, Any] = {"state": outcome}
        if stop is not None:
            expected["stop"] = stop
        if type(receipt) is not dict or receipt != expected:
            raise ValueError("Map did not acknowledge the exact controlled Stop outcome")

    @contextmanager
    def monitor(self, local_stop):
        with self._claim_lock:
            if not self.payload or self._monitor_attempted or self.control is not None:
                raise ValueError("owned receipt and single-use monitor required")
            self._monitor_attempted = True
        control = execution_control.Control(
            lambda: self.client.execution_control(self.binding["job_id"], self.payload),
            self.binding,
            10,
            started=self.started,
            local_stop=local_stop,
        )
        self.control = control
        until = self.started + self.duration_seconds if self.duration_seconds is not None else None
        with launch_guard.monotonic_deadline(until), execution_control.controlled(control):
            yield control


def _duration_matches(receipt, requested: int) -> bool:
    if not isinstance(receipt, dict):
        return False
    allocated, total, limit = (
        receipt.get(key)
        for key in ("allocated_seconds", "total_allocated_seconds", "limit_seconds")
    )
    if type(allocated) is not int or type(total) is not int or type(limit) is not int:
        return False
    return allocated == requested and allocated <= total <= limit <= 1000000000
