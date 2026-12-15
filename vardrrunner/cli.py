"""
vardrrunner — local automation runner for the VardrSec product family.

Runs security tooling on the operator's machine and syncs results to a VardrSec
backend (today: VardrMap) over HTTP. See https://github.com/VardrSec/VardrRunner.
"""

import importlib
import sys
from pathlib import Path
from typing import Any, cast

import typer

from vardrrunner import __version__, configs, shell, updates
from vardrrunner import runner as process_runner
from vardrrunner.commands import audit, auth, engagements, identity, imports, jobs, run, tools
from vardrrunner.commands import credentials as credentials_cmd
from vardrrunner.commands import doctor as doctor_cmd
from vardrrunner.commands import heartbeat as heartbeat_cmd
from vardrrunner.commands import managed_recovery as managed_recovery_cmd
from vardrrunner.commands import pipeline as pipeline_cmd
from vardrrunner.commands import setup as setup_cmd
from vardrrunner.commands import status as status_cmd
from vardrrunner.commands import test_cases as test_cases_cmd
from vardrrunner.commands import updates as updates_cmd
from vardrrunner.commands import worker_audit as worker_audit_cmd
from vardrrunner.commands import worker_reconcile as worker_reconcile_cmd
from vardrrunner.commands import workspace as workspace_cmd
from vardrrunner.terminal import operator_console

# Characters the CLI's output uses that legacy code pages (Windows cp1252 when
# output is piped or redirected) cannot encode.
_OUTPUT_PROBE = "✓✗→—…·"


def _harden_output_streams() -> None:
    """Never crash because a character can't be encoded on stdout/stderr.

    On Windows, output that goes to a pipe or file uses the legacy code page, so
    printing "✓" raised UnicodeEncodeError and aborted the command mid-way. For
    any stream that can't encode the characters we print, unencodable characters
    are replaced instead. Real consoles and UTF-8 streams are left untouched.
    Runs at import, before Typer renders `--help`.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        encoding = getattr(stream, "encoding", None)
        if reconfigure is None or not encoding:
            continue
        try:
            _OUTPUT_PROBE.encode(encoding)
        except UnicodeEncodeError:
            reconfigure(errors="replace")
        except LookupError:
            continue


_harden_output_streams()

console = operator_console()

# Shared across every command that resolves targets, so the cap is described
# identically in `run --help` and `pipeline run --help`.
_MAX_TARGETS_HELP = "Abort if resolved targets exceed this count (0 disables the cap)"

app = typer.Typer(
    name="vardrrunner",
    help="Run tools and manage evidence locally. Connected commands exchange jobs and results with VardrMap.",
    # A bare `vardrrunner` opens the console in a terminal and prints help elsewhere;
    # `_startup_cleanup` decides which, so Typer must not answer it first.
    no_args_is_help=False,
)


def _print_version(value: bool) -> None:
    # Offline by design (ADR 0012): only a release an explicit check already cached is named.
    if not value:
        return
    console.print(f"vardrrunner {__version__}")
    status = updates.cached()
    if status is not None and status.update_available:
        console.print(updates.notice(status))
    raise typer.Exit()


def _interactive() -> bool:
    """Only a person at a terminal gets the console: a script or pipe calling a bare
    `vardrrunner` keeps the help text and exit code 2 rather than waiting for input."""
    return sys.stdin.isatty() and sys.stdout.isatty()


@app.callback(invoke_without_command=True)
def _startup_cleanup(
    ctx: typer.Context,
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_print_version,
        is_eager=True,
        help="Show the installed version and exit.",
    ),
) -> None:
    """Remove sensitive temp state left by a previously interrupted process."""
    if ctx.invoked_subcommand not in {"worker-state", "worker-reconcile", "worker-bootstrap-state"}:
        process_runner.cleanup_sensitive_temp_dirs()
    if ctx.invoked_subcommand is not None:
        return
    if _interactive() and not shell.is_running():
        shell.run(app)
        raise typer.Exit()
    console.print(ctx.get_help())
    raise typer.Exit(2)


@app.command("mcp")
def mcp(
    standalone: bool = typer.Option(
        False, "--standalone", help="Read local workspace/run metadata without Map or write tools."
    ),
) -> None:
    """Serve connected Map tools, or opt into read-only standalone metadata.

    Serves over stdio. Requires the optional extra: `pip install vardrrunner[mcp]`.
    """
    try:
        # mcp_server defers its SDK imports to build_server(), so importing it alone succeeds
        # without the extra. Import the SDK here so a missing extra reaches the hint below.
        importlib.import_module("mcp.server")
        from vardrrunner import mcp_server
    except ImportError as exc:  # the mcp package (and its deps) are opt-in
        # Escape the [mcp] bracket so Rich prints it literally instead of as a tag.
        console.print(
            "[red]The MCP server needs the optional 'mcp' extra.[/red]\n"
            "Install it with:  [bold]pip install 'vardrrunner\\[mcp]'[/bold]"
        )
        raise typer.Exit(1) from exc
    if standalone:
        mcp_server.run(standalone=True)
    else:
        mcp_server.run()


@app.command("init")
def initialize(
    api_url: str | None = typer.Option(None, "--url", help="VardrMap API base URL"),
    api_key: str | None = typer.Option(
        None, "--key", help="vmap_ API key (prefer the hidden prompt or environment)"
    ),
    name: str | None = typer.Option(None, "--name", help="Human label for this runner"),
    production: bool = typer.Option(
        False, "--production", help="Require strict credential, disk, and durable-state checks"
    ),
    allow_plaintext: bool = typer.Option(
        False,
        "--allow-plaintext-credentials",
        help="Explicitly permit cleartext key storage when no keychain is available",
    ),
    non_interactive: bool = typer.Option(
        False, "--non-interactive", help="Never prompt; fail if required input is missing"
    ),
    install_tools: bool | None = typer.Option(
        None,
        "--install-tools/--no-install-tools",
        help="Install pinned, verified tools (asked interactively; off when unattended)",
    ),
):
    """Set up a runner for manual use; never install or start background services."""
    setup_cmd.initialize(
        api_url=api_url,
        api_key=api_key,
        name=name,
        production=production,
        allow_plaintext=allow_plaintext,
        non_interactive=non_interactive,
        install_tools=install_tools,
    )


# --------------------------------------------------------------------------- #
# Auth
# --------------------------------------------------------------------------- #

app.command("login")(auth.login)


@app.command()
def status():
    """Show config, API connectivity, and local tool availability."""
    status_cmd.run_status()


@app.command()
def doctor(
    as_json: bool = typer.Option(False, "--json", help="Emit a machine-readable JSON report"),
    production: bool = typer.Option(
        False,
        "--production",
        help="Require durable state, secure credentials, and disk headroom",
    ),
    platform: bool = typer.Option(
        False,
        "--platform",
        help="Require Map database and migration readiness (v1 /ready contract)",
    ),
    offline: bool = typer.Option(
        False,
        "--offline",
        help="Skip release-registry requests; still check the configured backend",
    ),
    standalone: bool = typer.Option(
        False,
        "--standalone",
        help="Check local Runner without Map credentials or API; use --offline to skip release discovery",
    ),
):
    """Deep preflight before running scans — exits non-zero on actionable failures."""
    doctor_cmd.run_doctor(
        as_json=as_json,
        production=production,
        platform=platform,
        offline=offline,
        **({"standalone": True} if standalone else {}),
    )


@app.command()
def heartbeat():
    """Send a heartbeat to VardrMap — reports hostname, version, and tool status."""
    heartbeat_cmd.send_heartbeat(quiet=False)


@app.command()
def logout():
    """Remove stored credentials (keychain + config file); keep the API URL."""
    auth.logout()


credentials_app = typer.Typer(
    help="Credential posture, and the credential references VardrGate jobs may use."
)
app.add_typer(credentials_app, name="credentials")

_APPROVAL_ENGAGEMENT = typer.Option(..., "--engagement", "-e", help="Engagement UUID")
_APPROVAL_ORIGIN = typer.Option(
    ..., "--origin", help="Target origin the case contacts, e.g. https://api.example.com"
)
_APPROVAL_ENV = typer.Option(None, "--env", help="Environment variable name (value_env)")
_APPROVAL_KEYCHAIN = typer.Option(None, "--keychain", help="OS keychain account (value_keychain)")


@credentials_app.callback(invoke_without_command=True)
def credentials(ctx: typer.Context):
    """Show where the API key comes from and how exposed it is (never shows the key)."""
    if ctx.invoked_subcommand is None:
        credentials_cmd.show_credentials()


@credentials_app.command("approve")
def credentials_approve(
    engagement_id: str = _APPROVAL_ENGAGEMENT,
    origin: str = _APPROVAL_ORIGIN,
    env: str | None = _APPROVAL_ENV,
    keychain: str | None = _APPROVAL_KEYCHAIN,
    issuer: str | None = typer.Option(
        None, "--issuer", help="Map URL or standalone for an expiring grant"
    ),
    expires_in: int | None = typer.Option(
        None,
        "--expires-in",
        min=1,
        max=86400,
        help="Explicit lifetime in seconds; requires --issuer",
    ),
):
    """Let VardrGate jobs for one engagement and origin use a credential reference."""
    if issuer is not None or expires_in is not None:
        credentials_cmd.approve(
            engagement_id, origin, env, keychain, issuer=issuer, expires_in=expires_in
        )
    else:
        credentials_cmd.approve(engagement_id, origin, env, keychain)


@credentials_app.command("approvals")
def credentials_approvals(
    issuer: str | None = typer.Option(
        None, "--issuer", help="Inspect this expiring-grant namespace"
    ),
):
    """List approved credential references (names only)."""
    credentials_cmd.list_approvals(**({"issuer": issuer} if issuer is not None else {}))


@credentials_app.command("revoke")
def credentials_revoke(
    engagement_id: str = _APPROVAL_ENGAGEMENT,
    origin: str = _APPROVAL_ORIGIN,
    env: str | None = _APPROVAL_ENV,
    keychain: str | None = _APPROVAL_KEYCHAIN,
    issuer: str | None = typer.Option(
        None, "--issuer", help="Revoke only this expiring-grant namespace"
    ),
):
    """Withdraw an approved credential reference."""
    credentials_cmd.revoke(
        engagement_id, origin, env, keychain, **({"issuer": issuer} if issuer is not None else {})
    )


workspace_app = typer.Typer(
    help="Local workspace metadata and explicitly approved native standalone Gate execution.",
    no_args_is_help=True,
)
app.add_typer(workspace_app, name="workspace")


@workspace_app.command("create")
def workspace_create(name: str = typer.Argument(..., help="Short workspace label, no credentials")):
    """Create an inert local workspace and print its metadata as JSON."""
    workspace_cmd.create(name)


@workspace_app.command("show")
def workspace_show(workspace_id: str = typer.Argument(..., help="Full local workspace ID")):
    """Show workspace metadata as JSON without contacting Map."""
    workspace_cmd.show(workspace_id)


@workspace_app.command("authority-init")
def workspace_authority_init(
    workspace_id: str = typer.Argument(..., help="Existing local workspace ID"),
    output: Path = typer.Option(
        ..., "--output", help="New private issuer directory outside execution state"
    ),
):
    """Provision an operator-only issuer; never mount it into a tool worker."""
    from vardrrunner.commands import workspace_authority

    workspace_authority.authority_init(workspace_id, output=output)


@workspace_app.command("authorize")
def workspace_authorize(
    workspace_id: str = typer.Argument(..., help="Existing local workspace ID"),
    authority: Path = typer.Option(..., "--authority", help="Private operator issuer directory"),
    case: Path = typer.Option(..., "--case", help="Reviewed Gate case or finite Recon inputs"),
    execution: Path | None = typer.Option(
        None, "--execution", help="Reviewed Gate options; defaults to bounded options"
    ),
    output: Path = typer.Option(..., "--output", help="New public signed bundle directory"),
    expires_in: int = typer.Option(
        900,
        "--expires-in",
        min=1,
        max=86400,
        help="Approval and reference grant lifetime in seconds",
    ),
    profile: str = typer.Option(
        "gate", "--profile", help="Explicit plan: gate or recon (finite DNS/HTTPS)"
    ),
):
    """Interactively approve one exact plan and its expiring credential references."""
    from vardrrunner.commands import workspace_authority

    workspace_authority.authorize(
        workspace_id,
        authority=authority,
        case=case,
        execution=execution,
        output=output,
        expires_in=expires_in,
        **({"profile": profile} if profile != "gate" else {}),
    )


@workspace_app.command("execute")
def workspace_execute(
    workspace_id: str = typer.Argument(..., help="Workspace bound by the signed bundle"),
    authorization: Path = typer.Option(
        ..., "--authorization", help="Existing public signed bundle directory"
    ),
    output: Path = typer.Option(..., "--output", help="New exclusive evidence directory"),
    export: Path | None = typer.Option(
        None, "--export", help="Optional new redacted terminal-run export directory"
    ),
):
    """Execute one approved native job, retain evidence, and optionally export it."""
    from vardrrunner.commands import workspace_authority

    workspace_authority.execute(
        workspace_id, authorization=authorization, output=output, export=export
    )


@workspace_app.command("gate")
def workspace_gate(
    workspace_id: str = typer.Argument(..., help="Local workspace bound by the signed approval"),
    approval: Path = typer.Option(..., "--approval", help="Existing signed human approval"),
    contract: Path = typer.Option(..., "--contract", help="Existing single-use execution contract"),
    plan: Path = typer.Option(..., "--plan", help="Exact reviewed fixed-Gate plan"),
    case: Path = typer.Option(..., "--case", help="Unresolved reviewed Gate case"),
    execution: Path = typer.Option(..., "--execution", help="Reviewed Gate execution options"),
    trust: Path = typer.Option(..., "--trust", help="Operator-selected public standalone trust"),
    output: Path = typer.Option(..., "--output", help="New exclusive evidence directory"),
):
    """Native Windows standalone Gate; existing signed permission and expiring grants required."""
    from vardrrunner.commands import workspace_gate as gate_cmd

    gate_cmd.run(
        workspace_id,
        approval=approval,
        contract=contract,
        plan=plan,
        case=case,
        execution=execution,
        trust=trust,
        output=output,
    )


@workspace_app.command("list")
def workspace_list(limit: int = typer.Option(100, "--limit", min=1, max=1000)):
    """List saved local workspace metadata as JSON without contacting Map."""
    workspace_cmd.list_workspaces(limit=limit)


@workspace_app.command("draft-gate")
def workspace_draft_gate(
    workspace_id: str = typer.Argument(..., help="Full local workspace ID"),
    run_id: str = typer.Option(..., "--run", help="Completed finite Recon run in this workspace"),
    output: Path = typer.Option(
        ..., "--output", help="New private directory for nonrunnable drafts"
    ),
):
    """Draft Gate cases from local Recon evidence; never authorize or queue work."""
    from vardrrunner.commands import workspace_drafts

    workspace_drafts.draft_gate(workspace_id, run_id=run_id, output=output)


audit_app = typer.Typer(
    help="Inspect and export the sanitized local execution journal.", no_args_is_help=True
)
app.add_typer(audit_app, name="audit")


@app.command("worker-state")
def worker_state(
    journal: str = typer.Option(..., "--journal", help="Explicit existing execution journal"),
    identity: str = typer.Option(..., "--identity", help="Explicit existing Runner identity"),
    runner_id: str = typer.Option(..., "--runner-id", help="Expected canonical Runner UUID"),
    runtime_id: str = typer.Option(..., "--runtime-id", help="Expected canonical runtime UUID"),
    runtime_sha256: str = typer.Option(..., "--runtime-sha256", help="Expected runtime digest"),
    admission_sha256: str = typer.Option(
        ..., "--admission-sha256", help="Expected admission digest"
    ),
):
    """Inspect explicit existing worker state offline, without startup cleanup."""
    worker_audit_cmd.worker_state(
        journal=journal,
        identity=identity,
        runner_id=runner_id,
        runtime_id=runtime_id,
        runtime_sha256=runtime_sha256,
        admission_sha256=admission_sha256,
    )


@app.command("worker-bootstrap-state")
def worker_bootstrap_state(
    journal: str = typer.Option(..., "--journal", help="Explicit absolute execution journal path"),
    identity: str = typer.Option(
        ..., "--identity", help="Explicit absolute existing Runner identity"
    ),
    runner_id: str = typer.Option(..., "--runner-id", help="Expected canonical Runner UUID"),
    selected_job_capability: bool = typer.Option(False, "--selected-job-capability", hidden=True),
) -> None:
    """Inspect an installed journal before the first managed worker, offline."""
    if selected_job_capability:
        typer.echo('{"schema":"vardr.worker-selected-job-admission/1"}')
        return
    worker_audit_cmd.worker_bootstrap_state(journal=journal, identity=identity, runner_id=runner_id)


@app.command("worker-reconcile")
def worker_reconcile(
    journal: str = typer.Option(..., "--journal", help="Explicit existing execution journal"),
    identity: str = typer.Option(..., "--identity", help="Explicit existing Runner identity"),
    runner_id: str = typer.Option(..., "--runner-id", help="Expected canonical Runner UUID"),
    runtime_id: str = typer.Option(..., "--runtime-id", help="Expected canonical runtime UUID"),
    runtime_sha256: str = typer.Option(..., "--runtime-sha256", help="Expected runtime digest"),
    admission_sha256: str = typer.Option(
        ..., "--admission-sha256", help="Expected admission digest"
    ),
):
    """Reconcile at most one exact original worker run; never execute or stop work."""
    worker_reconcile_cmd.worker_reconcile(
        journal=journal,
        identity=identity,
        runner_id=runner_id,
        runtime_id=runtime_id,
        runtime_sha256=runtime_sha256,
        admission_sha256=admission_sha256,
    )


@audit_app.command("list")
def audit_list(
    since: str | None = typer.Option(None, "--since", help="ISO timestamp lower bound"),
    limit: int = typer.Option(100, "--limit", min=1, max=10_000),
    as_json: bool = typer.Option(False, "--json", help="Emit machine-readable JSON"),
    engagement_id: str | None = typer.Option(
        None, "--engagement", "-e", help="Exact local engagement or workspace ID"
    ),
):
    """List recent journaled job runs."""
    audit.list_runs(since=since, limit=limit, as_json=as_json, engagement_id=engagement_id)


@audit_app.command("show")
def audit_show(run_id: str = typer.Argument(..., help="Full journal run ID")):
    """Show one journaled run as sanitized JSON."""
    audit.show_run(run_id)


@audit_app.command("export")
def audit_export(
    output: Path = typer.Option(..., "--output", "-o", help="Destination JSON file"),
    overwrite: bool = typer.Option(False, "--overwrite", help="Replace an existing export"),
    since: str | None = typer.Option(None, "--since", help="ISO timestamp lower bound"),
    limit: int = typer.Option(10_000, "--limit", min=1, max=10_000),
    engagement_id: str | None = typer.Option(
        None, "--engagement", "-e", help="Exact local engagement or workspace ID"
    ),
):
    """Atomically export sanitized journal records."""
    audit.export_runs(
        output=output, since=since, limit=limit, engagement_id=engagement_id, overwrite=overwrite
    )


@audit_app.command("reconcile-managed")
def audit_reconcile_managed(
    run_id: str = typer.Argument(..., help="Exact local managed journal run ID"),
):
    """Observe retained managed receipts and retire only exact local metadata."""
    managed_recovery_cmd.reconcile_managed_run(run_id=run_id)


@audit_app.command("export-run")
def audit_export_run(
    run_id: str = typer.Argument(..., help="One terminal journal run ID"),
    output: Path = typer.Option(..., "--output", "-o", help="New portable evidence directory"),
):
    """Export one run's redacted JSON evidence copy on supported POSIX systems."""
    audit.export_run(run_id=run_id, output=output)


@app.command()
def whoami():
    """Show the identity tied to the configured API key."""
    auth.whoami()


identity_app = typer.Typer(help="Inspect or label this runner installation.", no_args_is_help=True)
app.add_typer(identity_app, name="identity")


@identity_app.command("show")
def identity_show():
    """Show the stable runner ID, name, and hostname."""
    identity.show()


@identity_app.command("set-name")
def identity_set_name(name: str = typer.Argument(..., help="Human label, up to 128 characters")):
    """Persist a human-readable runner name."""
    identity.set_name(name)


tools_app = typer.Typer(
    help="Install and verify the pinned tools VardrRunner runs (~/.vardrmap/tools).",
    no_args_is_help=True,
)
app.add_typer(tools_app, name="tools")


@tools_app.command("install")
def tools_install(
    names: list[str] = typer.Argument(None, help="Tools to install, e.g. httpx nuclei"),
    all_tools: bool = typer.Option(False, "--all", help="Install every tool VardrRunner pins"),
    force: bool = typer.Option(False, "--force", help="Reinstall even if already verified"),
):
    """Install, update, or repair pinned tools; skip ones already up to date."""
    tools.install(names or [], all_tools=all_tools, force=force)


@tools_app.command("list")
def tools_list():
    """Show every tool, where it comes from, and whether it is verified."""
    tools.list_tools()


@tools_app.command("verify")
def tools_verify():
    """Re-hash managed tools against their install receipt."""
    tools.verify()


@tools_app.command("remove")
def tools_remove(name: str = typer.Argument(..., help="Tool to remove")):
    """Delete one managed tool."""
    tools.remove(name)


@tools_app.command("purge")
def tools_purge(yes: bool = typer.Option(False, "--yes", "-y", help="Skip the confirmation")):
    """Delete every managed tool and managed tool data."""
    tools.purge(yes=yes)


update_app = typer.Typer(help="Update VardrRunner to the newest release, or check for one.")
app.add_typer(update_app, name="update")


@update_app.callback(invoke_without_command=True)
def update(ctx: typer.Context):
    """Install the newest release now (pipx installs; other installers get the command)."""
    # The callback also runs before `update check`; only a bare `update` installs.
    if ctx.invoked_subcommand is None:
        updates_cmd.upgrade()


@update_app.command("check")
def update_check(
    as_json: bool = typer.Option(False, "--json", help="Emit machine-readable JSON"),
):
    """Check PyPI for a newer release without installing it."""
    updates_cmd.check(as_json=as_json)


# --------------------------------------------------------------------------- #
# Engagements
# --------------------------------------------------------------------------- #


@app.command(name="engagements")
def engagement_list():
    """List all engagements in VardrMap."""
    engagements.list_engagements()


@app.command()
def scope(engagement_id: str = typer.Argument(..., help="Engagement UUID")):
    """Show in-scope and out-of-scope items for an engagement."""
    engagements.show_scope(engagement_id)


# --------------------------------------------------------------------------- #
# Import
# --------------------------------------------------------------------------- #

import_app = typer.Typer(help="Import tool output files into VardrMap.", no_args_is_help=True)
app.add_typer(import_app, name="import")


@import_app.command("nuclei")
def import_nuclei(
    engagement_id: str = typer.Option(..., "--engagement", "-e", help="Engagement UUID"),
    file: Path = typer.Option(..., "--file", "-f", help="Path to nuclei JSONL output"),
):
    """Import a nuclei output file."""
    imports.import_file("nuclei", engagement_id, file)


@import_app.command("httpx")
def import_httpx(
    engagement_id: str = typer.Option(..., "--engagement", "-e", help="Engagement UUID"),
    file: Path = typer.Option(..., "--file", "-f", help="Path to httpx JSON/JSONL output"),
):
    """Import an httpx output file."""
    imports.import_file("httpx", engagement_id, file)


# --------------------------------------------------------------------------- #
# Jobs
# --------------------------------------------------------------------------- #

jobs_app = typer.Typer(help="Manage and execute scan job queue.", no_args_is_help=True)
app.add_typer(jobs_app, name="jobs")


@jobs_app.command("list")
def jobs_list():
    """List pending scan jobs."""
    jobs.list_jobs()


@jobs_app.command("run")
def jobs_run(
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompts"),
    controlled: bool = typer.Option(
        False, "--controlled", help="Require owned active-job control from a matching Map"
    ),
    expiring_grants: bool = typer.Option(
        False,
        "--expiring-grants",
        help="Require expiring Gate reference grants without legacy fallback",
    ),
    ordinary_recovery: bool = typer.Option(
        False,
        "--ordinary-recovery",
        help="Require a local evidence association for the already selected job",
    ),
    concurrency_budget: bool = typer.Option(
        False,
        "--concurrency-budget",
        help="Require an explicitly configured engagement capacity reservation; needs --controlled",
    ),
    target_budget: bool = typer.Option(
        False,
        "--target-budget",
        help="Require cumulative represented-origin allowance for fixed Gate; needs --controlled",
    ),
    duration_budget: int | None = typer.Option(
        None,
        "--duration-budget",
        min=1,
        max=86400,
        help="Allocate finite wall-permission seconds; requires --controlled and Map policy",
    ),
):
    """Claim and execute all pending scan jobs."""
    jobs.run_jobs(
        yes=yes,
        **({"controlled": True} if controlled else {}),
        **({"request_ordinary_recovery": True} if ordinary_recovery else {}),
        **({"expiring_grants": True} if expiring_grants else {}),
        **({"concurrency_budget": True} if concurrency_budget else {}),
        **({"target_budget": True} if target_budget else {}),
        **cast(
            dict[str, Any],
            {"duration_budget": duration_budget} if duration_budget is not None else {},
        ),
    )


@jobs_app.command("run-request", hidden=True)
def jobs_run_request(job_id: str, engagement_id: str, binding: str, requested_at: str):
    """Open the selected Ordinary request at Runner's local confirmation."""
    jobs.run_request(job_id, engagement_id, binding, requested_at)


@jobs_app.command("stop")
def jobs_stop(run_id: str = typer.Argument(..., help="Local journal run UUID")):
    """Request emergency stop of one locally owned controlled execution."""
    jobs.stop_job(run_id)


# --------------------------------------------------------------------------- #
# Run
# --------------------------------------------------------------------------- #

run_app = typer.Typer(
    help="Run a tool locally and upload results to VardrMap.", no_args_is_help=True
)
app.add_typer(run_app, name="run")


@run_app.command("httpx")
def run_httpx(
    engagement_id: str = typer.Option(..., "--engagement", "-e", help="Engagement UUID"),
    scope: bool = typer.Option(False, "--scope", help="Use in-scope assets from VardrMap"),
    from_recon: bool = typer.Option(
        False, "--from-recon", help="Use live recon items from VardrMap"
    ),
    target: str | None = typer.Option(None, "--target", help="Single inline target"),
    targets_file: Path | None = typer.Option(None, "--targets", help="Path to a targets .txt file"),
    limit: int = typer.Option(100, "--limit", help="Max recon items to use (--from-recon only)"),
    status_code: int | None = typer.Option(
        None, "--status-code", help="Filter recon by HTTP status code"
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    max_targets: int = typer.Option(
        run.MAX_TARGETS_DEFAULT, "--max-targets", min=0, help=_MAX_TARGETS_HELP
    ),
):
    """Run httpx locally and upload results to VardrMap."""
    run.run_httpx(
        engagement_id=engagement_id,
        scope=scope,
        from_recon=from_recon,
        target=target,
        targets_file=targets_file,
        limit=limit,
        status_code=status_code,
        yes=yes,
        max_targets=max_targets,
    )


@run_app.command("subfinder")
def run_subfinder(
    engagement_id: str = typer.Option(..., "--engagement", "-e", help="Engagement UUID"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    max_targets: int = typer.Option(
        run.MAX_TARGETS_DEFAULT, "--max-targets", min=0, help=_MAX_TARGETS_HELP
    ),
):
    """Run subfinder against wildcard scope entries and import discovered hosts."""
    run.run_subfinder(engagement_id=engagement_id, yes=yes, max_targets=max_targets)


@run_app.command("nuclei")
def run_nuclei(
    engagement_id: str = typer.Option(..., "--engagement", "-e", help="Engagement UUID"),
    scope: bool = typer.Option(False, "--scope", help="Use in-scope assets from VardrMap"),
    from_recon: bool = typer.Option(
        False, "--from-recon", help="Use live recon items from VardrMap"
    ),
    target: str | None = typer.Option(None, "--target", help="Single inline target"),
    targets_file: Path | None = typer.Option(None, "--targets", help="Path to a targets .txt file"),
    limit: int = typer.Option(100, "--limit", help="Max recon items to use (--from-recon only)"),
    status_code: int | None = typer.Option(
        None, "--status-code", help="Filter recon by HTTP status code"
    ),
    severity: str | None = typer.Option(
        None, "--severity", help="Comma-separated severities, e.g. high,critical"
    ),
    templates: str | None = typer.Option(
        None, "--templates", "-t", help="Nuclei template path or tag"
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    max_targets: int = typer.Option(
        run.MAX_TARGETS_DEFAULT, "--max-targets", min=0, help=_MAX_TARGETS_HELP
    ),
):
    """Run nuclei locally and upload results to VardrMap."""
    run.run_nuclei(
        engagement_id=engagement_id,
        scope=scope,
        from_recon=from_recon,
        target=target,
        targets_file=targets_file,
        limit=limit,
        status_code=status_code,
        severity=severity,
        templates=templates,
        yes=yes,
        max_targets=max_targets,
    )


@run_app.command("nmap")
def run_nmap(
    engagement_id: str = typer.Option(..., "--engagement", "-e", help="Engagement UUID"),
    scope: bool = typer.Option(False, "--scope", help="Use in-scope assets from VardrMap"),
    from_recon: bool = typer.Option(
        False, "--from-recon", help="Use live recon items from VardrMap"
    ),
    target: str | None = typer.Option(None, "--target", help="Single inline target"),
    targets_file: Path | None = typer.Option(None, "--targets", help="Path to a targets .txt file"),
    limit: int = typer.Option(500, "--limit", help="Max recon items to use (--from-recon only)"),
    top_ports: int = typer.Option(100, "--top-ports", help="Number of most-common ports to scan"),
    timing: int = typer.Option(
        3, "--timing", help="nmap timing template (0-4; 5 is never allowed)"
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    max_targets: int = typer.Option(
        run.MAX_TARGETS_DEFAULT, "--max-targets", min=0, help=_MAX_TARGETS_HELP
    ),
):
    """Run nmap service discovery locally and upload open ports to VardrMap.

    Optional and unsupported: refused unless VARDRRUNNER_ENABLE_NMAP=1 and nmap is
    installed by you. Use `run naabu` for supported port discovery.
    """
    run.run_nmap(
        engagement_id=engagement_id,
        scope=scope,
        from_recon=from_recon,
        target=target,
        targets_file=targets_file,
        limit=limit,
        top_ports=top_ports,
        timing=timing,
        yes=yes,
        max_targets=max_targets,
    )


@run_app.command("dnsx")
def run_dnsx(
    engagement_id: str = typer.Option(..., "--engagement", "-e", help="Engagement UUID"),
    scope: bool = typer.Option(False, "--scope", help="Use in-scope assets from VardrMap"),
    from_recon: bool = typer.Option(
        False, "--from-recon", help="Use live recon items from VardrMap"
    ),
    target: str | None = typer.Option(None, "--target", help="Single inline target"),
    targets_file: Path | None = typer.Option(None, "--targets", help="Path to a targets .txt file"),
    limit: int = typer.Option(500, "--limit", help="Max recon items to use (--from-recon only)"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    max_targets: int = typer.Option(
        run.MAX_TARGETS_DEFAULT, "--max-targets", min=0, help=_MAX_TARGETS_HELP
    ),
):
    """Resolve hosts with dnsx and upload the resolvable ones as recon targets."""
    run.run_dnsx(
        engagement_id=engagement_id,
        scope=scope,
        from_recon=from_recon,
        target=target,
        targets_file=targets_file,
        limit=limit,
        yes=yes,
        max_targets=max_targets,
    )


@run_app.command("naabu")
def run_naabu(
    engagement_id: str = typer.Option(..., "--engagement", "-e", help="Engagement UUID"),
    scope: bool = typer.Option(False, "--scope", help="Use in-scope assets from VardrMap"),
    from_recon: bool = typer.Option(
        False, "--from-recon", help="Use live recon items from VardrMap"
    ),
    target: str | None = typer.Option(None, "--target", help="Single inline target"),
    targets_file: Path | None = typer.Option(None, "--targets", help="Path to a targets .txt file"),
    limit: int = typer.Option(500, "--limit", help="Max recon items to use (--from-recon only)"),
    top_ports: int = typer.Option(100, "--top-ports", help="Number of most-common ports to scan"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    max_targets: int = typer.Option(
        run.MAX_TARGETS_DEFAULT, "--max-targets", min=0, help=_MAX_TARGETS_HELP
    ),
):
    """Port-scan hosts with naabu locally and upload open ports to VardrMap."""
    run.run_naabu(
        engagement_id=engagement_id,
        scope=scope,
        from_recon=from_recon,
        target=target,
        targets_file=targets_file,
        limit=limit,
        top_ports=top_ports,
        yes=yes,
        max_targets=max_targets,
    )


@run_app.command("katana")
def run_katana(
    engagement_id: str = typer.Option(..., "--engagement", "-e", help="Engagement UUID"),
    scope: bool = typer.Option(False, "--scope", help="Use in-scope assets from VardrMap"),
    from_recon: bool = typer.Option(
        False, "--from-recon", help="Use live recon items from VardrMap"
    ),
    target: str | None = typer.Option(None, "--target", help="Single inline target URL"),
    targets_file: Path | None = typer.Option(None, "--targets", help="Path to a targets .txt file"),
    limit: int = typer.Option(100, "--limit", help="Max recon items to use (--from-recon only)"),
    depth: int = typer.Option(3, "--depth", help="Maximum crawl depth (1-10)"),
    js_crawl: bool = typer.Option(
        False, "--js-crawl", help="Also parse JavaScript files for endpoints"
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    max_targets: int = typer.Option(
        run.MAX_TARGETS_DEFAULT, "--max-targets", min=0, help=_MAX_TARGETS_HELP
    ),
):
    """Crawl URLs with katana locally and upload discovered endpoints to VardrMap."""
    run.run_katana(
        engagement_id=engagement_id,
        scope=scope,
        from_recon=from_recon,
        target=target,
        targets_file=targets_file,
        limit=limit,
        depth=depth,
        js_crawl=js_crawl,
        yes=yes,
        max_targets=max_targets,
    )


@run_app.command("gau")
def run_gau(
    engagement_id: str = typer.Option(..., "--engagement", "-e", help="Engagement UUID"),
    subs: bool = typer.Option(
        True, "--subs/--no-subs", help="Include subdomains of each wildcard domain"
    ),
    providers: str | None = typer.Option(
        None, "--providers", help="Comma list of wayback,commoncrawl,otx,urlscan (default: all)"
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    max_targets: int = typer.Option(
        run.MAX_TARGETS_DEFAULT, "--max-targets", min=0, help=_MAX_TARGETS_HELP
    ),
):
    """Fetch archived URLs for wildcard scope domains with gau and upload them to VardrMap."""
    run.run_gau(
        engagement_id=engagement_id,
        subs=subs,
        providers=providers,
        yes=yes,
        max_targets=max_targets,
    )


@run_app.command("ffuf")
def run_ffuf(
    engagement_id: str = typer.Option(..., "--engagement", "-e", help="Engagement UUID"),
    scope: bool = typer.Option(False, "--scope", help="Use in-scope assets from VardrMap"),
    from_recon: bool = typer.Option(
        False, "--from-recon", help="Use live recon items from VardrMap"
    ),
    target: str | None = typer.Option(None, "--target", help="Single inline target URL"),
    targets_file: Path | None = typer.Option(None, "--targets", help="Path to a targets .txt file"),
    limit: int = typer.Option(100, "--limit", help="Max recon items to use (--from-recon only)"),
    wordlist: str = typer.Option(
        "common", "--wordlist", help="Wordlist name in ~/.vardrmap/wordlists (not a path)"
    ),
    extensions: str | None = typer.Option(
        None, "--extensions", help="Comma list of extensions to append, e.g. .php,.bak"
    ),
    match_codes: str | None = typer.Option(
        None, "--match-codes", help="Statuses to keep, e.g. 200,301,403 (default: ffuf's own)"
    ),
    rate: int = typer.Option(
        configs.FFUF_DEFAULT_RATE,
        "--rate",
        min=1,
        max=configs.FFUF_MAX_RATE,
        help="Requests per second, per target",
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    max_targets: int = typer.Option(
        run.MAX_TARGETS_DEFAULT, "--max-targets", min=0, help=_MAX_TARGETS_HELP
    ),
):
    """Fuzz site roots for hidden content with ffuf and upload what it finds to VardrMap."""
    run.run_ffuf(
        engagement_id=engagement_id,
        scope=scope,
        from_recon=from_recon,
        target=target,
        targets_file=targets_file,
        limit=limit,
        wordlist=wordlist,
        extensions=extensions,
        match_codes=match_codes,
        rate=rate,
        yes=yes,
        max_targets=max_targets,
    )


@run_app.command("dalfox")
def run_dalfox(
    engagement_id: str = typer.Option(..., "--engagement", "-e", help="Engagement UUID"),
    scope: bool = typer.Option(False, "--scope", help="Use in-scope assets from VardrMap"),
    from_recon: bool = typer.Option(
        False, "--from-recon", help="Use live recon items from VardrMap"
    ),
    target: str | None = typer.Option(None, "--target", help="Single inline target URL"),
    targets_file: Path | None = typer.Option(None, "--targets", help="Path to a targets .txt file"),
    limit: int = typer.Option(100, "--limit", help="Max recon items to use (--from-recon only)"),
    worker: int = typer.Option(
        10, "--worker", min=1, max=100, help="Concurrent workers per target"
    ),
    delay: int = typer.Option(
        0, "--delay", min=0, max=10_000, help="Milliseconds between requests, per worker"
    ),
    mining: bool = typer.Option(
        True, "--mining/--no-mining", help="Discover extra parameters to test"
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    max_targets: int = typer.Option(
        run.MAX_TARGETS_DEFAULT, "--max-targets", min=0, help=_MAX_TARGETS_HELP
    ),
):
    """Scan URLs for XSS with dalfox and upload the candidates to VardrMap."""
    run.run_dalfox(
        engagement_id=engagement_id,
        scope=scope,
        from_recon=from_recon,
        target=target,
        targets_file=targets_file,
        limit=limit,
        worker=worker,
        delay=delay,
        mining=mining,
        yes=yes,
        max_targets=max_targets,
    )


# --------------------------------------------------------------------------- #
# Pipeline
# --------------------------------------------------------------------------- #

pipeline_app = typer.Typer(help="Run a chain of tools as one recon pipeline.", no_args_is_help=True)
app.add_typer(pipeline_app, name="pipeline")


@pipeline_app.command("list")
def pipeline_list():
    """List the available pipelines and their tool chains."""
    pipeline_cmd.list_pipelines()


@pipeline_app.command("run")
def pipeline_run(
    name: str = typer.Argument(..., help="Pipeline name (see `pipeline list`)"),
    engagement_id: str = typer.Option(..., "--engagement", "-e", help="Engagement UUID"),
    severity: str | None = typer.Option(
        None, "--severity", help="nuclei severity filter for the scan stage"
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    continue_on_error: bool = typer.Option(
        False, "--continue-on-error", help="Keep going if a stage fails"
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Resolve first-stage targets and print the plan without executing"
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit a machine-readable JSON result"),
    max_targets: int = typer.Option(
        run.MAX_TARGETS_DEFAULT, "--max-targets", min=0, help=_MAX_TARGETS_HELP
    ),
):
    """Run every stage of a pipeline in order against an engagement."""
    pipeline_cmd.run_pipeline(
        name,
        engagement_id,
        severity=severity,
        yes=yes,
        continue_on_error=continue_on_error,
        dry_run=dry_run,
        as_json=as_json,
        max_targets=max_targets,
    )


cases_app = typer.Typer(
    help="Draft and save reviewed VardrGate authorization cases.", no_args_is_help=True
)
app.add_typer(cases_app, name="test-cases")


@cases_app.command("draft")
def draft_cases(
    engagement_id: str = typer.Argument(..., help="Engagement ID"),
    output: Path = typer.Option(..., "--output", help="New JSON file for operator review"),
    openapi: Path | None = typer.Option(None, "--openapi", help="OpenAPI 3.x JSON file"),
    endpoint_ids: list[str] = typer.Option(
        [], "--endpoint", help="Observed endpoint ID; repeat to select more"
    ),
    base_url: str = typer.Option("", "--base-url", help="Override the API server URL"),
    offset: int = typer.Option(0, "--offset", min=0),
    limit: int = typer.Option(50, "--limit", min=1, max=100),
) -> None:
    """Draft VardrGate cases from an OpenAPI file or observed operations into a review file."""
    test_cases_cmd.draft_cases(
        engagement_id, openapi, endpoint_ids, output, base_url, offset, limit
    )


@cases_app.command("save")
def save_cases(
    engagement_id: str = typer.Argument(..., help="Engagement ID"),
    file: Path = typer.Option(..., "--file", help="Reviewed JSON cases file"),
    reviewed: bool = typer.Option(
        False, "--reviewed", help="Confirm review of targets, identities and access decisions"
    ),
) -> None:
    """Save reviewed cases to VardrMap (requires --reviewed)."""
    test_cases_cmd.save_cases(engagement_id, file, reviewed)
