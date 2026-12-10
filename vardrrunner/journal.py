"""Durable local execution journal.

Every claimed backend job is represented by an explicit state machine in a
small SQLite database.  Transactions make each phase transition atomic; WAL
mode lets audit readers inspect state while a `jobs run` is active.  The journal
contains sanitized metadata only—never targets, credentials, headers, or raw
tool output.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import uuid
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import urlsplit, urlunsplit

from vardrrunner import manifests, ordinary_recovery, redaction
from vardrrunner.windows_journal import WindowsJournalError, WindowsJournalPin

SCHEMA_VERSION = 1
RETENTION_RECORD_LIMIT = 10_000
RETENTION_PATH_BYTES = 4096
RETENTION_TOTAL_BYTES = 8 * 1024 * 1024


_AuditRow = TypeVar("_AuditRow")


def audit_rows(
    rows: Iterable[_AuditRow], checkpoint: Callable[[], None] | None = None
) -> Iterator[_AuditRow]:
    """Keep existing row order, with optional cooperative inspection checkpoints."""
    for row in rows:
        if checkpoint is not None:
            checkpoint()
        yield row


class JournalError(RuntimeError):
    """The journal is unavailable, corrupt, or received an invalid transition."""


def _journal_path_info(path: Path) -> os.stat_result | None:
    """Observe the target and retain its identity for the Windows handle check."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        raise JournalError("Cannot inspect journal path") from None
    try:
        # Preserve leaf symlinks to ordinary files; dangling/special targets refuse.
        if stat.S_ISLNK(info.st_mode):
            info = path.stat()
        if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise JournalError("Unsupported nonregular or reparse journal target")
    except OSError:
        raise JournalError("Cannot inspect journal target") from None
    return info


def journal_path_present(path: Path) -> bool:
    """Observe an ordinary journal target, not a race-safe open or I/O deadline."""
    return _journal_path_info(path) is not None


def journal_path_identity(path: Path) -> tuple[int, int]:
    """Require the existing ordinary DB identity; WAL updates do not replace it."""
    observed = _journal_path_info(path)
    if observed is None or observed.st_ino <= 0:
        raise JournalError("Existing journal identity unavailable")
    return observed.st_dev, observed.st_ino


@contextmanager
def journal_connection(
    path: Path,
    *,
    readonly: bool = False,
    expected_identity: tuple[int, int] | None = None,
) -> Iterator[sqlite3.Connection]:
    """Use one canonical DB/WAL identity; keep Windows names pinned until close.

    POSIX retains the existing observed-file check, not a race-safe open promise.
    Read-only SQLite connections can still create or change WAL sidecars.
    """
    observed = _journal_path_info(path)
    must_exist = readonly or expected_identity is not None
    if expected_identity is not None and (
        observed is None or (observed.st_dev, observed.st_ino) != expected_identity
    ):
        raise JournalError("Original journal identity changed")
    try:
        canonical = path.resolve(strict=must_exist)
        guard = (
            WindowsJournalPin(canonical, create=not must_exist, observed=observed)
            if os.name == "nt"
            else nullcontext()
        )
        with guard:
            target = (
                canonical.as_uri() + ("?mode=ro" if readonly else "?mode=rw")
                if must_exist
                else canonical
            )
            con = sqlite3.connect(target, uri=must_exist, timeout=5.0)
            try:
                if (
                    expected_identity is not None
                    and journal_path_identity(path) != expected_identity
                ):
                    raise JournalError("Original journal identity changed")
                yield con
            finally:
                con.close()
    except OSError:
        raise JournalError("Cannot open journal path") from None
    except WindowsJournalError:
        raise JournalError("Cannot pin journal path") from None


class Phase(str, Enum):
    DISCOVERED = "discovered"
    VALIDATING = "validating"
    TARGETS_RESOLVED = "targets_resolved"
    CLAIMING = "claiming"
    CLAIMED = "claimed"
    EXECUTING = "executing"
    ARTIFACT_READY = "artifact_ready"
    UPLOADING = "uploading"
    FINALIZING = "finalizing"
    DONE = "done"
    FAILED = "failed"
    INTERRUPTED = "interrupted"
    STOP_WORK = "stop_work"
    SKIPPED = "skipped"


TERMINAL_PHASES = frozenset(
    {Phase.DONE, Phase.FAILED, Phase.INTERRUPTED, Phase.STOP_WORK, Phase.SKIPPED}
)
_TERMINAL_VALUES = tuple(sorted(phase.value for phase in TERMINAL_PHASES))

_FORWARD: dict[Phase, frozenset[Phase]] = {
    Phase.DISCOVERED: frozenset({Phase.VALIDATING}),
    Phase.VALIDATING: frozenset({Phase.TARGETS_RESOLVED}),
    Phase.TARGETS_RESOLVED: frozenset({Phase.CLAIMING, Phase.FINALIZING}),
    Phase.CLAIMING: frozenset({Phase.CLAIMED}),
    Phase.CLAIMED: frozenset({Phase.EXECUTING, Phase.FINALIZING}),
    Phase.EXECUTING: frozenset({Phase.ARTIFACT_READY, Phase.FINALIZING}),
    Phase.ARTIFACT_READY: frozenset({Phase.UPLOADING}),
    Phase.UPLOADING: frozenset({Phase.FINALIZING}),
    Phase.FINALIZING: frozenset({Phase.DONE}),
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_backend_url(url: str) -> str:
    """Keep backend identity while dropping userinfo, query strings and fragments."""
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    if parsed.port:
        host = f"{host}:{parsed.port}"
    return urlunsplit((parsed.scheme, host, parsed.path.rstrip("/"), "", ""))


@dataclass(frozen=True)
class RunRecord:
    run_id: str
    job_id: str
    backend_url: str
    engagement_id: str
    job_type: str
    tool: str
    job_schema_version: int
    target_source: str
    target_count: int
    command_profile: dict[str, Any]
    phase: Phase
    pid: int | None
    run_dir: str | None
    artifact_path: str | None
    artifact_sha256: str | None
    artifact_size: int | None
    manifest_path: str | None
    last_event: str | None
    upload_state: str
    started_at: str
    claimed_at: str | None
    completed_at: str | None
    status: str
    failure_category: str | None
    failure_reason: str | None
    warnings: list[dict[str, str]]
    updated_at: str

    def manifest_payload(self) -> dict[str, Any]:
        data = asdict(self)
        data["phase"] = self.phase.value
        data.pop("backend_url", None)
        data.pop("manifest_path", None)
        return data


@dataclass(frozen=True)
class RetainedPaths:
    run_dir: str | None
    artifact_path: str | None
    manifest_path: str | None


def unfinished_records(
    con: sqlite3.Connection, *, checkpoint: Callable[[], None] | None = None
) -> list[RunRecord]:
    """Validate the existing unfinished-row selection on the caller's snapshot."""
    rows = con.execute(
        """SELECT * FROM runs
            WHERE phase NOT IN (?, ?, ?, ?, ?)
            ORDER BY started_at""",
        _TERMINAL_VALUES,
    )
    return [Journal._record(row) for row in audit_rows(rows, checkpoint)]


class Journal:
    """Transaction-safe journal repository; one short-lived connection per call."""

    def __init__(self, path: Path):
        self.path = Path(path)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._migrate()
        except (OSError, sqlite3.Error) as exc:
            raise JournalError(f"cannot open execution journal: {exc}") from exc

    @classmethod
    def open_existing(cls, path: Path, *, expected_identity: tuple[int, int]) -> Journal:
        """Open the selected current DB without creation, migration or repair."""
        return _ExistingJournal(path, expected_identity)

    @classmethod
    def read_existing(cls, path: Path, run_id: str) -> RunRecord | None:
        """Inspect one current-schema record without creating or migrating storage."""
        try:
            with journal_connection(Path(path), readonly=True) as con:
                con.row_factory = sqlite3.Row
                if con.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
                    raise JournalError("unsupported read-only journal schema")
                row = con.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            return cls._record(row) if row else None
        except (OSError, sqlite3.Error):
            raise JournalError("cannot inspect existing execution journal") from None

    @classmethod
    def read_existing_ordinary_recovery(cls, path: Path, run_id: str) -> tuple[str, str] | None:
        """Read the optional association from the protected journal without creating it."""
        try:
            with journal_connection(Path(path), readonly=True) as con:
                con.execute("BEGIN")
                if con.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
                    raise JournalError("unsupported read-only journal schema")
                kind = con.execute(
                    "SELECT type FROM sqlite_schema WHERE name = 'ordinary_recovery'"
                ).fetchone()
                if kind != ("table",):
                    return None
                rows = con.execute(
                    """SELECT installation_binding, association_sha256 FROM ordinary_recovery
                    WHERE run_id = ?""",
                    (run_id,),
                ).fetchmany(2)
                if len(rows) == 1 and all(ordinary_recovery.is_digest(value) for value in rows[0]):
                    return rows[0]
                return None
        except (OSError, sqlite3.Error):
            raise JournalError("cannot inspect existing Ordinary recovery association") from None

    @classmethod
    def read_existing_paths(cls, path: Path) -> list[RetainedPaths]:
        """Read complete, bounded path references for conservative retention.

        A destructive cleanup decision must never use a truncated inventory.
        This is a SQLite read, not a promise of unchanged filesystem sidecars.
        """
        try:
            with journal_connection(Path(path), readonly=True) as con:
                con.row_factory = sqlite3.Row
                if con.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
                    raise JournalError("unsupported read-only journal schema")
                # Bound database-encoded bytes before Python materializes them.
                # A bytes sentinel cannot be mistaken for an admissible text path.
                rows = con.execute(
                    """SELECT
                    CASE WHEN run_dir IS NULL THEN NULL
                         WHEN typeof(run_dir)='text' AND length(CAST(run_dir AS BLOB))<=?
                         THEN run_dir ELSE x'00' END,
                    CASE WHEN artifact_path IS NULL THEN NULL
                         WHEN typeof(artifact_path)='text' AND length(CAST(artifact_path AS BLOB))<=?
                         THEN artifact_path ELSE x'00' END,
                    CASE WHEN manifest_path IS NULL THEN NULL
                         WHEN typeof(manifest_path)='text' AND length(CAST(manifest_path AS BLOB))<=?
                         THEN manifest_path ELSE x'00' END
                    FROM runs LIMIT ?""",
                    (RETENTION_PATH_BYTES,) * 3 + (RETENTION_RECORD_LIMIT + 1,),
                )
                records: list[RetainedPaths] = []
                total = 0
                for row in rows:
                    if len(records) >= RETENTION_RECORD_LIMIT:
                        raise JournalError("journal retention inventory exceeds safe limit")
                    values = tuple(row)
                    if any(value is not None and not isinstance(value, str) for value in values):
                        raise JournalError("unsupported journal retention path")
                    sizes = [len(value.encode("utf-8")) for value in values if value is not None]
                    if any(size > RETENTION_PATH_BYTES for size in sizes):
                        raise JournalError("unsupported journal retention path")
                    total += sum(sizes)
                    if total > RETENTION_TOTAL_BYTES:
                        raise JournalError("journal retention inventory exceeds safe byte limit")
                    records.append(RetainedPaths(*values))
                return records
        except (OSError, sqlite3.Error):
            raise JournalError("cannot inspect existing execution journal") from None

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with journal_connection(self.path) as con:
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA foreign_keys = ON")
            con.execute("PRAGMA busy_timeout = 5000")
            yield con

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        """Commit or roll back the transaction and always close the handle."""
        with self._connect() as con:
            with con:
                yield con

    def _migrate(self) -> None:
        with self._connection() as con:
            version = int(con.execute("PRAGMA user_version").fetchone()[0])
            if version > SCHEMA_VERSION:
                raise JournalError(
                    f"journal schema {version} is newer than supported {SCHEMA_VERSION}"
                )
            if version == 0:
                con.executescript(
                    """
                    PRAGMA journal_mode = WAL;
                    CREATE TABLE runs (
                        run_id TEXT PRIMARY KEY,
                        job_id TEXT NOT NULL,
                        backend_url TEXT NOT NULL,
                        engagement_id TEXT NOT NULL,
                        job_type TEXT NOT NULL,
                        tool TEXT NOT NULL,
                        job_schema_version INTEGER NOT NULL,
                        target_source TEXT NOT NULL,
                        target_count INTEGER NOT NULL DEFAULT 0,
                        command_profile TEXT NOT NULL DEFAULT '{}',
                        phase TEXT NOT NULL,
                        pid INTEGER,
                        run_dir TEXT,
                        artifact_path TEXT,
                        artifact_sha256 TEXT,
                        artifact_size INTEGER,
                        manifest_path TEXT,
                        last_event TEXT,
                        upload_state TEXT NOT NULL DEFAULT 'not_started',
                        started_at TEXT NOT NULL,
                        claimed_at TEXT,
                        completed_at TEXT,
                        status TEXT NOT NULL,
                        failure_category TEXT,
                        failure_reason TEXT,
                        warnings_json TEXT NOT NULL DEFAULT '[]',
                        updated_at TEXT NOT NULL
                    );
                    CREATE INDEX idx_runs_job_id ON runs(job_id);
                    CREATE INDEX idx_runs_phase ON runs(phase);
                    CREATE UNIQUE INDEX idx_runs_one_active_job ON runs(job_id)
                    WHERE phase NOT IN ('done', 'failed', 'interrupted', 'stop_work', 'skipped');
                    PRAGMA user_version = 1;
                    """
                )
            try:
                # Use SQLite's canonical name while its Windows pins remain held;
                # an unpinned input alias must not redirect the permission update.
                database = Path(con.execute("PRAGMA database_list").fetchone()[2])
                database.chmod(stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass

    def begin(
        self,
        *,
        job_id: str,
        backend_url: str,
        engagement_id: str,
        job_type: str,
        tool: str,
        target_source: str,
        command_profile: dict[str, Any] | None = None,
        job_schema_version: int = 1,
    ) -> RunRecord:
        """Create a run unless this job already has an unfinished attempt."""
        now = utc_now()
        run_id = uuid.uuid4().hex
        profile = redaction.redact(command_profile or {})
        try:
            with self._connection() as con:
                con.execute("BEGIN IMMEDIATE")
                existing = self._active_for_job(con, job_id)
                if existing:
                    return existing
                con.execute(
                    """INSERT INTO runs (
                    run_id, job_id, backend_url, engagement_id, job_type, tool,
                    job_schema_version, target_source, command_profile, phase,
                    started_at, status, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        run_id,
                        job_id,
                        normalize_backend_url(backend_url),
                        engagement_id,
                        job_type,
                        tool,
                        job_schema_version,
                        target_source,
                        json.dumps(profile, sort_keys=True),
                        Phase.DISCOVERED.value,
                        now,
                        "active",
                        now,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            # A second process may have inserted between opening connections.
            # The partial unique index is authoritative; return its winner.
            existing = self.active_for_job(job_id)
            if existing:
                return existing
            raise JournalError("could not create a unique active run") from exc
        record = self.get(run_id)
        if record is None:  # pragma: no cover - SQLite insert invariant
            raise JournalError("journal insert disappeared")
        return record

    def transition(self, run_id: str, phase: Phase, **fields: Any) -> RunRecord:
        """Atomically move a run forward, rejecting impossible state changes."""
        with self._connection() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            if row is None:
                raise JournalError(f"unknown run {run_id}")
            current = Phase(row["phase"])
            if current in TERMINAL_PHASES and phase != current:
                raise JournalError(
                    f"terminal journal run cannot change {current.value} -> {phase.value}"
                )
            if (
                phase != current
                and phase not in TERMINAL_PHASES
                and phase not in _FORWARD.get(current, frozenset())
            ):
                raise JournalError(f"invalid journal transition {current.value} -> {phase.value}")

            allowed = {
                "target_count",
                "pid",
                "run_dir",
                "artifact_path",
                "artifact_sha256",
                "artifact_size",
                "manifest_path",
                "last_event",
                "upload_state",
                "claimed_at",
                "completed_at",
                "status",
                "failure_category",
                "failure_reason",
                "warnings_json",
            }
            unknown = set(fields) - allowed
            if unknown:
                raise JournalError(f"unsupported journal field(s): {', '.join(sorted(unknown))}")
            con.execute(
                """UPDATE runs SET
                    target_count = ?, pid = ?, run_dir = ?, artifact_path = ?,
                    artifact_sha256 = ?, artifact_size = ?, manifest_path = ?,
                    last_event = ?, upload_state = ?, claimed_at = ?, completed_at = ?,
                    status = ?, failure_category = ?, failure_reason = ?, warnings_json = ?,
                    phase = ?, updated_at = ?
                WHERE run_id = ?""",
                (
                    *(
                        fields.get(name, row[name])
                        for name in (
                            "target_count",
                            "pid",
                            "run_dir",
                            "artifact_path",
                            "artifact_sha256",
                            "artifact_size",
                            "manifest_path",
                            "last_event",
                            "upload_state",
                            "claimed_at",
                            "completed_at",
                            "status",
                            "failure_category",
                            "failure_reason",
                            "warnings_json",
                        )
                    ),
                    phase.value,
                    utc_now(),
                    run_id,
                ),
            )
        record = self.get(run_id)
        if record is None:  # pragma: no cover - transaction invariant
            raise JournalError(f"run {run_id} disappeared after transition")
        return record

    def mark_claim_token_required(self, run_id: str) -> RunRecord:
        """Persist only the need for a claim capability, never its bearer value."""
        with self._connection() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(
                "SELECT phase, command_profile FROM runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            if row is None or row["phase"] != Phase.CLAIMING.value:
                raise JournalError("claim capability marker requires a claiming run")
            try:
                profile = json.loads(row["command_profile"])
            except (TypeError, ValueError) as exc:
                raise JournalError("journal contains invalid command profile") from exc
            if not isinstance(profile, dict):
                raise JournalError("journal contains invalid command profile")
            profile["claim_token_required"] = True
            con.execute(
                "UPDATE runs SET command_profile = ?, updated_at = ? WHERE run_id = ?",
                (json.dumps(profile, sort_keys=True), utc_now(), run_id),
            )
        record = self.get(run_id)
        if record is None:  # pragma: no cover - transaction invariant
            raise JournalError(f"run {run_id} disappeared after claim marker")
        return record

    def record_ordinary_recovery(
        self,
        run_id: str,
        *,
        job_id: str,
        engagement_id: str,
        origin: str,
        installation_binding: str,
        association_sha256: str,
        request_id: str | None = None,
        plain_claim: bool = False,
        claim_nonce: str | None = None,
    ) -> None:
        """Retain an authenticated recovery association without changing the run."""
        if not all(type(value) is str and value for value in (job_id, engagement_id, origin)):
            raise JournalError("invalid ordinary recovery run identity")
        for value, width in (
            (run_id, 32),
            (installation_binding, 64),
            (association_sha256, 64),
        ):
            if type(value) is not str or not re.fullmatch(rf"[0-9a-f]{{{width}}}", value):
                raise JournalError("invalid ordinary recovery association")
        if (plain_claim or request_id is not None) and request_id != ordinary_recovery.request_id(
            job_id
        ):
            raise JournalError("ordinary recovery request identity mismatch")
        if (plain_claim != (claim_nonce is not None)) or (
            plain_claim
            and (
                not ordinary_recovery.is_digest(claim_nonce)
                or ordinary_recovery.claim_digest(
                    request_id,
                    job_id,
                    engagement_id,
                    origin,
                    installation_binding,
                    run_id,
                    claim_nonce,
                )
                != association_sha256
            )
        ):
            raise JournalError("ordinary recovery witness does not match this claim")

        expected = (installation_binding, association_sha256)
        try:
            with self._connection() as con:
                con.execute("BEGIN IMMEDIATE")
                row = con.execute(
                    """SELECT phase, pid, claimed_at, command_profile FROM runs
                    WHERE run_id = ? AND job_id = ? AND engagement_id = ? AND backend_url = ?""",
                    (run_id, job_id, engagement_id, origin),
                ).fetchone()
                if row is None:
                    raise JournalError("ordinary recovery run identity mismatch")
                if (
                    row["phase"] not in (Phase.CLAIMING.value, Phase.CLAIMED.value)
                    or row["pid"] is not None
                ):
                    raise JournalError("ordinary recovery requires a claiming or claimed run")
                profile = json.loads(row["command_profile"])
                if (
                    not isinstance(profile, dict)
                    or "managed_profile" in profile
                    or "standalone_profile" in profile
                ):
                    raise JournalError(
                        "ordinary recovery requires an Ordinary controlled or claimed run"
                    )
                if plain_claim:
                    if (
                        "controlled" in profile
                        or row["phase"] != Phase.CLAIMED.value
                        or not row["claimed_at"]
                        or profile.get("claim_token_required") is not True
                    ):
                        raise JournalError(
                            "ordinary recovery requires the successful original claim"
                        )
                elif profile.get("controlled") is not True:
                    raise JournalError("ordinary recovery requires an Ordinary controlled run")
                con.execute(
                    """CREATE TABLE IF NOT EXISTS ordinary_recovery (
                        run_id TEXT NOT NULL PRIMARY KEY REFERENCES runs(run_id),
                        installation_binding TEXT NOT NULL,
                        association_sha256 TEXT NOT NULL UNIQUE
                    )"""
                )
                inserted = con.execute(
                    """INSERT INTO ordinary_recovery (run_id, installation_binding, association_sha256)
                    VALUES (?, ?, ?) ON CONFLICT(run_id) DO NOTHING""",
                    (run_id, *expected),
                )
                retained = con.execute(
                    """SELECT installation_binding, association_sha256
                    FROM ordinary_recovery WHERE run_id = ?""",
                    (run_id,),
                ).fetchone()
                if retained is None or tuple(retained) != expected:
                    raise JournalError("ordinary recovery association conflict")
                if plain_claim:
                    marker = profile.get("ordinary_evidence_verification")
                    if inserted.rowcount == 0 and marker != "local-journal-v1":
                        raise JournalError("ordinary recovery verification conflict")
                    con.execute("""CREATE TABLE IF NOT EXISTS ordinary_claim_witness (
                        run_id TEXT PRIMARY KEY NOT NULL REFERENCES ordinary_recovery(run_id),
                        nonce TEXT NOT NULL UNIQUE
                    )""")
                    if inserted.rowcount == 1:
                        con.execute(
                            "INSERT INTO ordinary_claim_witness (run_id, nonce) VALUES (?, ?)",
                            (run_id, claim_nonce),
                        )
                    retained_nonce = con.execute(
                        "SELECT nonce FROM ordinary_claim_witness WHERE run_id = ?",
                        (run_id,),
                    ).fetchone()
                    if retained_nonce is None or retained_nonce[0] != claim_nonce:
                        raise JournalError("ordinary recovery witness conflict")
                    profile["ordinary_evidence_verification"] = "local-journal-v1"
                if request_id is not None:
                    evidence = {
                        "request_id": request_id,
                        "installation_binding": installation_binding,
                        "association_sha256": association_sha256,
                    }
                    if "ordinary_evidence" in profile and profile["ordinary_evidence"] != evidence:
                        raise JournalError(
                            "ordinary recovery request conflicts with the retained record"
                        )
                    if "ordinary_evidence" not in profile:
                        profile["ordinary_evidence"] = evidence
                        con.execute(
                            "UPDATE runs SET command_profile = ? WHERE run_id = ?",
                            (json.dumps(profile, sort_keys=True), run_id),
                        )
        except sqlite3.IntegrityError:
            raise JournalError("ordinary recovery association conflict") from None
        except (sqlite3.Error, TypeError, ValueError):
            raise JournalError("cannot retain ordinary recovery association") from None

    def record_ordinary_stop(
        self, run_id: str, *, outcome: str, reason: str, bind_association: bool = False
    ) -> dict[str, str] | None:
        """Save a confirmed observation from the original process owner before delivery to Map."""
        if outcome not in ("cancelled", "failed") or not re.fullmatch(r"[a-z][a-z_]{0,63}", reason):
            raise JournalError("invalid ordinary stop observation")
        return self._ordinary_stop(run_id, outcome, reason, bind_association=bind_association)

    def acknowledge_ordinary_stop(
        self, run_id: str, *, outcome: str, receipt: dict[str, str] | None = None
    ) -> None:
        self._ordinary_stop(run_id, outcome, None, receipt=receipt)

    def _ordinary_stop(
        self,
        run_id: str,
        outcome: str,
        reason: str | None,
        *,
        bind_association: bool = False,
        receipt: dict[str, str] | None = None,
    ) -> dict[str, str] | None:
        with self._connection() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(
                "SELECT phase, command_profile FROM runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            if not row or Phase(row["phase"]) in TERMINAL_PHASES:
                raise JournalError("ordinary stop requires an unfinished run")
            profile = json.loads(row["command_profile"])
            if (
                profile.get("controlled") is not True
                or "managed_profile" in profile
                or "standalone_profile" in profile
            ):
                raise JournalError("ordinary stop requires the original controlled run")
            if bind_association:
                association = con.execute(
                    "SELECT association_sha256 FROM ordinary_recovery WHERE run_id = ?", (run_id,)
                ).fetchone()
                if association is None or not ordinary_recovery.is_digest(association[0]):
                    raise JournalError("ordinary stop association unavailable")
                assert reason is not None
                receipt = {
                    "run_id": run_id,
                    "association_sha256": association[0],
                    "outcome": outcome,
                    "reason": reason,
                }
            observation = profile.get("ordinary_stop")
            if observation is None and reason is not None:
                profile["ordinary_stop"] = {
                    "outcome": outcome,
                    "reason": reason,
                    "acknowledged": False,
                    **({"receipt": receipt} if receipt is not None else {}),
                }
            elif (
                not isinstance(observation, dict)
                or observation.get("outcome") != outcome
                or observation.get("receipt") != receipt
            ):
                raise JournalError("ordinary stop observation mismatch")
            elif reason is None:
                observation["acknowledged"] = True
            elif observation.get("reason") != reason:
                raise JournalError("ordinary stop reason mismatch")
            con.execute(
                "UPDATE runs SET command_profile = ? WHERE run_id = ?",
                (json.dumps(profile, sort_keys=True), run_id),
            )
            if bind_association:
                con.execute(
                    "UPDATE runs SET pid = NULL, status = ?, last_event = ?, failure_reason = ? "
                    "WHERE run_id = ?",
                    (outcome, reason, reason, run_id),
                )
            return receipt

    def finish(
        self,
        run_id: str,
        phase: Phase,
        *,
        status: str,
        failure_category: str | None = None,
        failure_reason: str | None = None,
    ) -> RunRecord:
        """Close a run and atomically create its sanitized manifest when possible."""
        if phase not in TERMINAL_PHASES:
            raise JournalError(f"{phase.value} is not terminal")
        record = self.transition(
            run_id,
            phase,
            status=status,
            completed_at=utc_now(),
            failure_category=failure_category,
            failure_reason=redaction.redact_text(failure_reason or "") or None,
        )
        if record.run_dir:
            manifest = manifests.write_run_manifest(Path(record.run_dir), record.manifest_payload())
            record = self.transition(run_id, phase, manifest_path=str(manifest))
        return record

    def attach_artifact(self, run_id: str, path: Path) -> RunRecord:
        digest, size = manifests.artifact_digest(path)
        return self.transition(
            run_id,
            Phase.ARTIFACT_READY,
            artifact_path=str(path),
            artifact_sha256=digest,
            artifact_size=size,
        )

    def get(self, run_id: str) -> RunRecord | None:
        with self._connection() as con:
            row = con.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        return self._record(row) if row else None

    def request_stop(self, run_id: str) -> None:
        """Durable local request only; never signal an unverified/reused PID."""
        record = self.get(run_id)
        if record is None or record.phase in TERMINAL_PHASES:
            raise JournalError("run is missing or already terminal")
        if not record.command_profile.get("controlled"):
            raise JournalError("run has no controlled execution monitor")
        with self._connection() as con:
            con.execute("CREATE TABLE IF NOT EXISTS local_stop_requests (run_id TEXT PRIMARY KEY)")
            con.execute("INSERT OR IGNORE INTO local_stop_requests VALUES (?)", (run_id,))

    def stop_requested(self, run_id: str) -> bool:
        with self._connection() as con:
            exists = con.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='local_stop_requests'"
            ).fetchone()
            return bool(
                exists
                and con.execute(
                    "SELECT 1 FROM local_stop_requests WHERE run_id = ?", (run_id,)
                ).fetchone()
            )

    def managed_claim_exists(self, run_id: str) -> bool:
        """Read-only recovery fence; never initialize prototype tables here."""
        try:
            with self._connection() as con:
                exists = con.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='managed_claim_intents'"
                ).fetchone()
                return bool(
                    exists
                    and con.execute(
                        "SELECT 1 FROM managed_claim_intents WHERE run_id=?", (run_id,)
                    ).fetchone()
                )
        except sqlite3.Error:
            raise JournalError("managed_claim_state_unavailable") from None

    def active_for_job(self, job_id: str) -> RunRecord | None:
        with self._connection() as con:
            return self._active_for_job(con, job_id)

    def _active_for_job(self, con: sqlite3.Connection, job_id: str) -> RunRecord | None:
        row = con.execute(
            """SELECT * FROM runs
                WHERE job_id = ? AND phase NOT IN (?, ?, ?, ?, ?)
                ORDER BY started_at DESC LIMIT 1""",
            (job_id, *_TERMINAL_VALUES),
        ).fetchone()
        return self._record(row) if row else None

    def unfinished(self) -> list[RunRecord]:
        with self._connection() as con:
            return unfinished_records(con)

    def list(
        self,
        *,
        since: str | None = None,
        limit: int = 100,
        engagement_id: str | None = None,
    ) -> list[RunRecord]:
        query = "SELECT * FROM runs"
        params: list[Any] = []
        conditions = []
        if since:
            conditions.append("started_at >= ?")
            params.append(since)
        if engagement_id is not None:
            conditions.append("engagement_id = ?")
            params.append(engagement_id)
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY started_at DESC LIMIT ?"
        params.append(max(1, min(limit, 10_000)))
        with self._connection() as con:
            rows = con.execute(query, params).fetchall()
        return [self._record(row) for row in rows]

    @staticmethod
    def _record(row: sqlite3.Row) -> RunRecord:
        try:
            profile = json.loads(row["command_profile"])
            warnings = json.loads(row["warnings_json"])
        except (TypeError, ValueError) as exc:
            raise JournalError("journal contains invalid JSON") from exc
        return RunRecord(
            run_id=row["run_id"],
            job_id=row["job_id"],
            backend_url=row["backend_url"],
            engagement_id=row["engagement_id"],
            job_type=row["job_type"],
            tool=row["tool"],
            job_schema_version=row["job_schema_version"],
            target_source=row["target_source"],
            target_count=row["target_count"],
            command_profile=profile,
            phase=Phase(row["phase"]),
            pid=row["pid"],
            run_dir=row["run_dir"],
            artifact_path=row["artifact_path"],
            artifact_sha256=row["artifact_sha256"],
            artifact_size=row["artifact_size"],
            manifest_path=row["manifest_path"],
            last_event=row["last_event"],
            upload_state=row["upload_state"],
            started_at=row["started_at"],
            claimed_at=row["claimed_at"],
            completed_at=row["completed_at"],
            status=row["status"],
            failure_category=row["failure_category"],
            failure_reason=row["failure_reason"],
            warnings=warnings,
            updated_at=row["updated_at"],
        )


class _ExistingJournal(Journal):
    """Only the explicit reconciliation facade uses this noncreating repository."""

    def __init__(self, path: Path, expected_identity: tuple[int, int]):
        self.path = Path(path)
        self._expected_identity = expected_identity
        with self._connect():
            pass

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with journal_connection(self.path, expected_identity=self._expected_identity) as con:
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA foreign_keys = ON")
            con.execute("PRAGMA busy_timeout = 5000")
            if con.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
                raise JournalError("unsupported existing journal schema")
            yield con
