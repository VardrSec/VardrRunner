# VardrRunner — CLI Reference

Standalone workspaces support explicitly approved execution through the native
Windows path or the distribution's guarded Linux container launcher.
[Finite Recon](finite-recon.md) is selected with
`workspace authorize --profile recon`; Gate remains the default.
The original Recon /1 projection does not support execution. Support for
source capabilities depends on the installed component revisions and platform.
Windows database/ancestor replacement protection and canonical WAL reads are implemented.
On POSIX, the observed-file precheck does not prevent concurrent pathname replacement.
Read-only SQLite access can maintain sidecars and is not an unchanged filesystem snapshot.
Use the distribution's [Full installation](https://github.com/VardrSec/VardrSec/blob/main/docs/installation.md)
or [Mapless walkthrough](https://github.com/VardrSec/VardrSec/blob/main/docs/mapless.md)
for the supported pinned Compose paths. The distribution's
[platform guide](https://github.com/VardrSec/VardrSec/blob/main/docs/platforms.md)
describes tested container hosts separately from the native command requirements below.

The separately prepared persistent-v3 worker is inactive by default and requires
explicit distribution enrollment and enablement. Its original-key
observation and metadata reconciliation preserve existing audit commands and
never recreate execution authority or replay an uncertain request. Finite v1/v2
receipts retain their original meaning; they do not prove persistent availability.

Persistent availability applies while the trusted worker channel remains healthy.
An idle channel disconnect enters bounded cleanup; it never grants a replacement
execution handle or automatically restarts the worker. Callback/journal failures
retain their no-reuse hold even after a clean thread join.

If an optional finite v3 idle policy is selected, its claim cutoff closes
permanently before a bounded nonspawning wait for the native owner. The fixed
five-second shutdown reserve grants no job authority or renewed claim window.
Native exit 124 is an optional-idle diagnostic, not job success or a confirmed
physical-stop receipt. This adds no CLI flag and enables no worker.
Python's idle discovery window cannot establish a clean shutdown: after it
closes, Runner rechecks native readiness and full holds without sending another
request. Explicit count completion retains its existing clean return.

DNSx invocations suppress automatic version checks. Standalone finite Recon still
requires its separate authorization for DNS/HTTP targets and auxiliary services.
Existing connected commands retain their meaning.

Journal reads, workspace inventory and credential-grant transactions resolve ordinary
symlinks to the canonical database/WAL path. Windows retains non-reparse database and
ancestor handles without delete sharing through each SQLite connection; hardlinked
databases refuse to avoid separate WAL names. Legitimate SQLite writers remain allowed.
POSIX retains its observed-file precheck rather than a race-resistant open.
Inspection can still create or change SQLite sidecars.

The Full launcher's `jobs run --controlled [--yes]` option requires
matching Map execution-control endpoints. Use `vardrrunner jobs stop RUN_ID` to
request local emergency stop of that journal run. A stop request is not confirmed
termination. Ordinary invocation keeps existing behavior. See [support limits](limitations.md)
for lease, ownership, platform and partial-evidence limits. No worker is enabled.

For `vardrgate_api_test` jobs, reviewed identities can additionally declare
`preflight: {url, expected_status, json_fields}`. The matching Gate build checks a
same-origin GET session endpoint against public principal metadata before resource
testing. Runner requires Gate's `--require-identity-preflight` capability and
refuses missing/inconsistent diagnostics. Failed checks upload safe case-bound
evidence and fail the job; they are not a zero-findings success. No new Runner
flag or environment variable is required. Upgrade Gate/Runner and the Map backend
before using these cases; older Runner builds lack the capability guard.

All commands are sub-commands of `vardrrunner`. Run any command with `--help` for its
exact flags. Commands that talk to the backend require a prior `login` (they exit with a
helpful message otherwise).

```
vardrrunner [COMMAND] [SUBCOMMAND] [OPTIONS]
vardrrunner --version        # or -V: print the installed version and exit
```

`--version` makes no network request. If an earlier `status` or `update check` cached a
newer release (within 24 hours), it adds an `Update available` line naming `vardrrunner update`.

Every command that acts on an engagement takes `--engagement <uuid>`, or `-e <uuid>`. The
old `--program` and `-p` names were removed in v0.52.0.

---

## Console — type commands without `vardrrunner`

A bare `vardrrunner` at a terminal opens an interactive console:

```text
PS> vardrrunner
 .::::::::::::::::::::::.    VardrRunner 0.51.0
 ::                    ::    A product of VardrSec · https://www.vardrsec.com
 ...
vardrrunner > heartbeat
vardrrunner > use 3f2a9c1e-…
vardrrunner(3f2a9c1e) > scope
vardrrunner(3f2a9c1e) > exit
```

- Commands in the console use the same flags as their one-shot versions. A leading
  `vardrrunner` is accepted (`vardrrunner jobs list`).
- When stdin or stdout is not a terminal (a script, pipe or CI job), bare `vardrrunner`
  prints help and exits 2, as before.
- Quotes work as in a shell. Backslashes are kept, so Windows paths need no escaping.

| Console command | Effect |
|---|---|
| `use <engagement-id>` | Fill in `--engagement`, and the ID `scope` takes, for every command. A value typed on the line still wins. |
| `back` | Clear the engagement |
| `banner` | Show the banner again |
| `help`, `?`, `--help` | List the commands available in this console |
| `exit`, `quit`, Ctrl+D | Leave |

- **Errors keep the console open.** Ctrl+C cancels the running command, not the console.
- **`mcp` is refused,** because it serves over the terminal the console reads from. Run
  `vardrrunner mcp` from your shell.
- **After `update`,** if a newer version was installed, the console says so and closes,
  because the open session still holds the old code. Run `vardrrunner` to reopen it.
- **The banner** shows the version, tool, pipeline and job-type counts, the VardrMap host,
  a cached update notice, a quote and a tip. It makes no network request and never shows
  the API key. Quotes without a primary source are credited "attributed to". In a window
  narrower than 84 columns the shield is left out.
- **Tab completion and history** need the optional `shell` extra
  (`pipx inject vardrrunner prompt_toolkit`). History is kept in memory only, so a key typed
  on the line is never written to disk. Without the extra the console uses a plain prompt.

---

## `init` — guided host setup

```bash
vardrrunner init
vardrrunner init --non-interactive --name runner-a
```

`init` composes the secure setup steps in their required order: configure or reuse auth,
create the stable runner identity, initialize the durable journal, offer to install the
pinned scan tools, then run `doctor`. Setup succeeds only when the final doctor
profile succeeds. It is safe to rerun; completed local state is reused.

Setup never installs or starts a background service, including in production mode.
Accepting every interactive prompt cannot enable startup. The former `--install-service`,
`--start-service`, `--no-start-service`, and `--env-file` options were removed in 0.51.0
and fail as unknown options. Use `run` or `pipeline run` for direct execution.
Use the Full installation launcher for queued jobs.

| Option | Purpose |
|--------|---------|
| `--url` / `--key` | Supply VardrMap credentials; omit `--key` interactively for a hidden prompt |
| `--name` | Set the durable human runner label |
| `--production` | Require strict credential, disk, identity, and journal checks |
| `--install-tools` / `--no-install-tools` | Install pinned, verified scan tools. Asked interactively (default yes); off under `--non-interactive` unless `--install-tools` is passed |
| `--allow-plaintext-credentials` | Explicitly accept config-file key storage if no keychain exists |
| `--non-interactive` | Never prompt; fail if auth input is missing |

Non-interactive setup accepts existing environment credentials. Prefer the hidden prompt
over `--key` so the credential does not enter shell history. To replace only the key later,
use `login`.

---

## `login`
Save or replace the VardrMap API key without re-running setup, for example after rotating
the key. Use `init` for first-time setup. `login` verifies the key against `GET /me` before
saving anything, then stores it in the **OS keychain** (macOS Keychain / Windows Credential
Locker / Linux Secret Service). The backend URL is kept in `~/.vardrmap/config.json`. On a
machine with no keyring backend, login fails closed unless cleartext storage is explicitly
accepted.

```bash
vardrrunner login
```

Until v0.52.0 this was `vardrrunner login vardrmap`.

| Option | Purpose |
|--------|---------|
| `--url` | Backend base URL; prompted for if omitted, defaulting to the saved one |
| `--key` | The `vmap_` API key; prompted for (with hidden input) if omitted |
| `--allow-plaintext-credentials` | Permit cleartext storage when no OS keychain exists |

**Login fails closed.** With no OS keychain available — or when a keychain write fails —
`login` verifies your key, **saves nothing**, and exits 1 rather than quietly writing
cleartext to `~/.vardrmap/config.json`. It prints three routes: use `VARDRMAP_API_KEY`
(recommended for servers; nothing touches disk), install a keyring backend, or pass
`--allow-plaintext-credentials` to accept it deliberately. See
[support limits](limitations.md).

**Prefer the prompt for the key.** Passing `--key` puts a live credential into your shell
history — on PowerShell it persists to `(Get-PSReadlineOption).HistorySavePath`, and on
POSIX shells to `~/.bash_history` or equivalent. Omitting `--key` reads it with echo
disabled, so it never reaches your history.

That is the only thing the prompt protects. **Where the key is then stored does not depend
on how you supplied it:** if an OS keychain is available it goes there; otherwise login
refuses unless `--allow-plaintext-credentials` was supplied. `vardrrunner credentials` and
`doctor` both report which source is in use. On a headless box or a container, where a
keyring backend usually is not present, set
`VARDRMAP_API_KEY` in the environment instead of logging in at all; nothing is written to
disk on that path.

Key resolution order at runtime: **`VARDRMAP_API_KEY` env → keychain → config file**.

## `logout`
Remove the stored API key from the keychain and config file. The backend URL is left in
place (re-authenticate with `login`); warns if `VARDRMAP_API_KEY` is still set.

```bash
vardrrunner logout
```

## `credentials`
Report how this machine is authenticated, without ever displaying the key: source
(`environment` / `keychain` / `config file`), whether it is encrypted at rest, keychain
availability, whether the config file holds cleartext, and file permissions. Exits
non-zero when no credential is configured, so it composes into provisioning scripts.

```bash
vardrrunner credentials
```

Only the OS keychain counts as **encrypted at rest**. `VARDRMAP_API_KEY` is not written
to disk by the runner — a real improvement — but any process running as your user can
read it, so it is reported as unencrypted rather than safe.

### `credentials approve | approvals | revoke`
Approve the credential references a queued `vardrgate_api_test` case may use. A
reference is resolved only when it is approved here for the job's engagement and for
every origin the case contacts (request, setup steps, preflights, write verifier).
Approvals store names, never values, in the owner-only config file. See
[support limits](limitations.md).

```bash
vardrrunner credentials approve --engagement <id> --origin https://api.example.com --env OWNER_TOKEN
vardrrunner credentials approve --engagement <id> --origin https://api.example.com --keychain peer
vardrrunner credentials approvals
vardrrunner credentials revoke --engagement <id> --origin https://api.example.com --env OWNER_TOKEN
```

| Flag | Meaning |
|---|---|
| `--engagement` / `-e` | Engagement UUID the approval applies to |
| `--origin` | Target URL; reduced to `scheme://host[:port]` (default ports dropped) |
| `--env` | Environment variable name a case's `value_env` may name |
| `--keychain` | Keychain account (service `vardrrunner-secrets`) a case's `value_keychain` may name |

Exactly one of `--env` / `--keychain` is required. Invalid input exits 2; revoking an
approval that does not exist exits 1.

## `whoami`
Show the identity tied to the configured API key (`GET /me`). Confirms *which* account a
key belongs to without printing the key itself.

```bash
vardrrunner whoami
```

---

## `identity`

Each installation has a stable UUID independent of hostname and a human-readable label:

```bash
vardrrunner identity show
vardrrunner identity set-name chicago-runner-1
```

The first identity is created at `~/.vardrmap/runner-identity.json` with owner-only
permissions. Corrupt state fails closed; it is never silently replaced with a new UUID.
Set `VARDRUNNER_NAME` for a deployment-time label override without rewriting the file.

---

## `engagements`
List every engagement visible to the configured key.

```bash
vardrrunner engagements
```


## `scope`
Show the in-scope and out-of-scope items for one engagement — useful before a run to
confirm what the `--scope` target source will expand to.

```bash
vardrrunner scope <engagement-id>
```

---

## `status`
Show the installed version, local configuration, and each external tool's source: a verified
managed install, an unverified copy on `PATH`, or missing. Does not require auth for the
local parts. This is the quick human glance — *"show me where I stand."*

```bash
vardrrunner status
```

The Version section runs a cached release check, so it makes at most one PyPI request a
day. An outdated install shows `WARN` with the newer version and `Run vardrrunner update`.
An unreachable registry is a warning, never a failure. Nothing is installed.

---

## `doctor`
`doctor` checks Runner prerequisites and prints remediation hints. It exits 0
when the selected checks have no failures. Execution readiness and authorization
are checked separately for the intended workflow.

```bash
vardrrunner doctor                                         # inspect this Runner
vardrrunner doctor --json                                  # machine-readable report
vardrrunner doctor --production                            # strict health profile
vardrrunner doctor --platform --offline --json              # Map readiness, no release discovery
vardrrunner doctor --standalone --offline --json            # Local checks only
```

Checks: installed version against the latest release, credential source (env vs file), backend URL validity (HTTPS), config-file
permissions, API auth, identity, journal, run-dir writability, free disk,
effective resource policy, tool versions and sources, and per-pipeline readiness. Output falls back to plain ASCII when the terminal or a redirect can't encode its status symbols (Windows piped output), so a redirected report never crashes.
**Failures** (no creds, bad URL, auth failure, unwritable run dir, critically low disk, zero
tools, or a managed tool that **fails hash verification**) set a non-zero exit; missing
individual tools, unverified `PATH` copies of tools VardrRunner can manage, a missing
naabu capture library, low-ish disk, and a newer VardrRunner release (`version: 0.48.0,
update available: 0.49.0`, remediation `Run vardrrunner update`) are **warnings** that don't
block. By default the version check asks PyPI (5-second timeout); if it can't, the line is OK and
says the check could not run.

`--offline` skips release-registry requests; it still checks the configured
backend and local tools/state. It does not mean zero network traffic. It neither
downloads nor installs updates. The JSON/text version row records that release
discovery was skipped.

`--platform` additionally requires a Map backend implementing the v1 `GET /ready`
contract. It reports `platform database` and `platform migrations`;
both must pass for a healthy result. A 503 is read as an explicit unready state,
without retrying; 404, redirects, malformed/unsupported or inconsistent responses,
timeouts and TLS failures fail the requested check. Response/error text is not
echoed. Default doctor runs do not call `/ready`, preserving older Map support.

This checks database connectivity and the reported Alembic revision marker, not
every table, UI availability, installation-version compatibility or successful
scan execution. Map displays backend readiness in Settings. Use `vardrsec doctor` for distribution
prerequisites. Runner diagnostics never apply migrations, repair the platform or
run queued jobs.

`--production` additionally treats plaintext credentials as a failure, raises disk
thresholds to 1 GiB minimum / 5 GiB warning, verifies the execution journal and stable
identity. JSON output includes
`"profile": "standard" | "production" | "standalone" | "standalone-production"`.
`--standalone` checks Runner without Map credentials or API calls and cannot be
combined with `--platform`.

---

## `heartbeat`
Send a single heartbeat to the backend (hostname, version, OS, tool availability). Useful
to confirm connectivity and that the backend's Bridge sees this machine.

```bash
vardrrunner heartbeat
```

The heartbeat also advertises runner version, job-schema versions, and capabilities. A
newer backend may return compatibility constraints. Definite mismatches pause queue claims;
warnings and legacy responses do not.

---

## `update` — install or check for runner releases

```bash
vardrrunner update                       # install the newest release now
vardrrunner update check [--json]        # only report whether one exists
```

Both always ask public PyPI metadata (and refresh the cache under
`~/.vardrmap/update-check.json` that `status` and `--version` read).

`update` installs in the foreground, only when a newer release exists:

- **pipx install** (the documented one): it runs `pipx upgrade vardrrunner`, then confirms
  the new version from a fresh interpreter: `Updated to VardrRunner 0.49.0.` `pipx upgrade`
  keeps packages added with `pipx inject`, such as the `mcp` extra.
- **uv, a plain virtualenv, or an unrecognized layout**: it prints the command for that
  installer (`uv tool upgrade vardrrunner`, `python -m pip install --upgrade vardrrunner`)
  and exits 1 without installing. pip would have to replace the running `vardrrunner.exe`.
- If the installer fails, or exits 0 but leaves the old version, `update` shows its output
  and exits non-zero.

Nothing updates on its own: only typing `vardrrunner update` installs anything.

---

## `mcp` — serve the engagement to an AI agent

```bash
pip install 'vardrrunner[mcp]'   # one-time: the MCP server is an optional extra
vardrrunner mcp                  # serve connected tools over stdio
vardrrunner mcp --standalone     # local read-only metadata; no Map configuration
```

Runs a [Model Context Protocol](https://modelcontextprotocol.io) server over stdio so an MCP
client — Claude Code, Claude Desktop — can drive a VardrMap engagement with the same `vmap_`
key this runner already uses. The agent's model is supplied by the client; this command only
adapts VardrMap's API to MCP tools. See [support limits](limitations.md).

The explicit `--standalone` surface exposes only `list_local_workspaces` and
`get_local_run(workspace_id, run_id)`. It reads the existing journal without creating
or migrating it. Workspace labels, paths, target responses, credentials, error text
and artifact contents are omitted. Run reads require the selected workspace and a
standalone controlled-run binding. Lists are bounded and report `has_more`; recorded
phases and artifact hashes are metadata, not independent verification. This mode
has no authority, execution, queue, export or connected Map tools. It uses the same
optional MCP dependency and stdio transport; default connected behavior is unchanged.

Register it once with your client:

```bash
claude mcp add vardr -- vardrrunner mcp        # Claude Code
```

For Claude Desktop, add to its MCP config:

```json
{ "mcpServers": { "vardr": { "command": "vardrrunner", "args": ["mcp"] } } }
```

**Tools exposed**

| Kind | Tools |
|------|-------|
| Read (no change) | `list_engagements`, `get_engagement`, `list_scope`, `list_authorizations`, `list_findings`, `get_finding_activity`, `list_assets`, `list_api_endpoints`, `list_recon`, `list_jobs`, `get_job_events`, `list_reports`, `list_deliverables`, `get_deliverable_revision`, `list_methodologies`, `get_methodology`, `list_api_playbooks`, `get_api_playbook`, `list_evidence`, `list_proposals`, `preview_job`, `draft_test_cases` |
| Write (client asks you to approve each) | `queue_job`, `queue_pipeline`, `create_finding`, `draft_report`, `propose_scope_item`, `propose_authorization`, `propose_rate_ceiling` |

The three `propose_*` tools create a **pending proposal** in VardrMap — a scope item, an
authorization, or a request-rate ceiling — that you approve in the console's Scope section.
The agent cannot apply one: there is no approve tool, so a prompt-injected agent can only file
a proposal you see and reject. Each takes a `reason` and a `source`. Needs a VardrMap with the
agent-proposals endpoints.

`draft_test_cases` is grouped as a read because it stores and queues nothing — it is
VardrMap's `test-cases/preview`, which returns drafts and says so.

**Two writes are withheld because they are assertions only you can make.** This is a
different reason from the scope/delete set below, which is withheld to bound what a
compromised agent could do:

- **Saving a VardrGate test case.** Saving declares that a human reviewed the case, which is
  the entire purpose of that step — see `test-cases save --reviewed`. The agent drafts;
  you review and save.
- **Creating or revising a client deliverable.** A revision is immutable and is the document
  handed to the client. The agent reads deliverables (`list_deliverables`,
  `get_deliverable_revision`) and can draft the per-finding write-up with `draft_report`,
  which is always created as a `draft` — it takes no status argument, so it cannot mark
  anything final or delivered.

**Prompts (the workflows you repeat on every engagement)**

**Request rate.** `get_engagement` returns the engagement's `max_request_rate` (requests
per second, or null). The backend applies it to `httpx`, `nuclei`, `katana` and `ffuf`, so a
queued job stays within a program's stated rate even when no rate is set; an agent may pass a
lower `config.rate` but cannot exceed the ceiling. The agent sees this on `get_engagement`
and in the server instructions, so it can stay inside a no-DoS / rate-limited program.

In Claude Code these appear as `/mcp__vardr__brief` and friends; each takes an
`engagement_id`, and asks you which engagement to use when you leave it blank.

| Prompt | What it does |
|--------|--------------|
| `brief` | Where the engagement stands — scope, which tools have run, findings by severity, reports — and the three things to do next. Queues nothing. |
| `triage` | Works through the findings inventory and judges each one: real or a bare template match, whether the severity holds, what evidence exists, and the smallest check that would confirm it. Optional `severity` narrows it. |
| `untested` | Compares the declared scope and discovered surface against the jobs actually run, names the gaps, and proposes an ordered plan with `preview_job` target counts before anything is queued. |
| `api_playbook` | Reads a versioned API-01/02/03 guide from Map and plans the next steps. Optional `playbook_id`; asks when blank. Queues nothing, makes no API call at expansion and keeps routine updates concise. |
| `methodology` | Walks a published methodology against the engagement and sorts every item into evidenced (with job or finding ids), not evidenced where a job would help, or not evidenced where hands-on work is needed. Optional `methodology_id`. |
| `retest` | Verifies a fix landed: restates the issue, proposes a check, follows the job, and reports fixed / still present / inconclusive. Optional `finding_id`. |

**What `retest` can and cannot do.** `queue_job` takes a target *source* (scope or recon),
not a target, so this server cannot scope a job to the single asset a retest wants. The
prompt says so and offers two honest routes: queue the narrowest available job while stating
it is broader than the finding, or run `vardrrunner run <tool> --engagement <id> --target
<asset>` locally, which does take one target. It reads `get_finding_activity` to see whether
a retest already happened and what it concluded, then judges the outcome from whether an
equivalent finding returns in `list_findings` and from the job's events — there is no tool
here that reads a job's scan results directly, so it names the signal it used. Recording the
retest against the finding's history stays with you: the server reads that history but
cannot append to it.

**Methodology checklists.** `list_methodologies` and `get_methodology` serve two versioned
checklists that ship inside the package — the **OWASP API Security Top 10 (2023)** and the
**OWASP Web Security Testing Guide (4.2)**. Neither tool makes an API call; the data is
local. Each methodology is pinned to an exact edition and each item carries its source URL,
so a write-up can cite what it was assessed against.

A checklist item is a **suggestion, never coverage**. No item carries a status, and the
schema refuses one — `status`, `covered`, `done` and `coverage` are rejected outright at
load time. Whether this engagement has covered an item comes only from its own jobs and
findings.

Each item carries `method`, which says **how it is tested, not whether it has been**:

- `tooling` — a job type here can produce evidence bearing on the item. Evidence of a
  *candidate*: a nuclei match is not a confirmed finding.
- `manual` — no job type here can establish it; it is tested by hand. Business logic,
  authentication flows and session handling are in this group. Queueing more scans will
  never cover one of these, but **recorded manual work evidences it just as a job does** — a
  hand-tested authentication issue with a finding and an activity entry is evidenced. Such an
  item may still name a job type worth a look.

The two are independent, and the field was briefly named `evidence`, which invited reading
"tested by hand" as "unevidenced". The old name is now refused at load so the conflation
cannot creep back.

The `methodology` prompt sorts on the **record**, not the method: evidenced (citing job or
finding ids), not evidenced where a job would help, and not evidenced where hands-on work is
needed. It is told not to report a percentage or a score, because a number invites reading a
plan as a certification.

**Scope.** The WSTG entry is a category-level planning guide covering the guide's twelve
top-level categories by section number. OWASP identifies each individual test scenario
separately, in the form `WSTG-<version>-<category>-<number>` (for example
`WSTG-v42-INFO-02`); scenario-level mapping is deliberately deferred, and each methodology
carries a `scope` field saying so, so a category is never mistaken for coverage of a specific
scenario id.

Only identifiers, official titles and source URLs are referenced from OWASP, whose guides are
published under CC BY-SA 4.0 and credited per methodology in an `attribution` field. The
"what to look at" notes and job-type suggestions are this project's own.

`brief` reads the authorization behind the work from `list_authorizations` (not
`get_engagement`, which returns the engagement's own fields and scope), and keeps the
per-finding write-ups (`list_reports`) separate from the client-facing documents
(`list_deliverables`) rather than conflating the two.

A prompt is **instructions only** — expanding one makes no API call and embeds no
engagement data. Prompt text arrives as the most trusted content in the agent's
context, and finding titles, recon URLs and scanner output all come from the targets
under test; pasting those into a prompt would put target-controlled strings in that
trusted position. The agent gathers what it needs with the read tools instead, where
the result is already framed as untrusted data.

**Not exposed, by design:** editing scope or authorization, stop-work, any delete, and
member/API-key/settings management — do those in the UI. Withholding a scope-editing tool is
the main guard against prompt injection: the agent reads target-controlled text (response
bodies, scanner output) and must not be able to act on a planted "add this to scope"
instruction. Read tools return one page at a time with the true `count`, an `offset`, and a
`next_offset` to follow until it is `null`; filters (`severity`, `source`, `status`) are applied by
VardrMap **before** paging, so they cover the whole inventory rather than one page. This needs
VardrMap v0.39.0 or newer; against an older backend the reads fail with a clear message instead of
reporting a first-page sample as the total. Large recon or
asset tables never flood the agent. A queued job that falls outside scope still returns
warnings in the legacy manual workflow; those warnings do not enforce scope.
Controlled and managed execution additionally require their signed target and
execution restrictions. A pending AI queue proposal is not approval to execute.

Requires a configured key (as for any authenticated command). The command exits with an
install hint if the `mcp` extra is missing.

---

## `test-cases` — draft and save reviewed authorization cases

```bash
vardrrunner test-cases draft <engagement-id> --output review.json --endpoint <id> [--endpoint <id> ...]
vardrrunner test-cases draft <engagement-id> --output review.json --openapi api.json [--base-url https://api.example.test]
vardrrunner test-cases save  <engagement-id> --file review.json --reviewed
```

Drafts [VardrGate](https://github.com/VardrSec/VardrGate) authorization test cases from the
engagement's observed API operations, or from an OpenAPI 3.x JSON file, and saves them only after
you have reviewed them. Nothing is queued: run a saved case from the job composer.

- **`draft`** asks VardrMap to generate drafts and writes them to a **new** file (`--output` must not
  exist, so a draft you are editing is never overwritten). Exactly one of `--endpoint` (repeatable)
  or `--openapi` is required. `--offset` / `--limit` (1-100, default 50) page through large inputs;
  the file records `total` and `next_offset`. A draft containing a literal credential value is refused
  and no file is written; identities use `value_env` / `value_keychain` references that this runner
  resolves locally at run time.
- **Review the file.** Replace `{path variables}` with concrete values, set each identity's secret
  reference, and replace every `skip` with `allow` or `deny`. Observed responses say what the API
  *does*, not who *should* have access, so drafts never guess. Delete cases you do not want.
- **`save`** needs `--reviewed` (your confirmation that you checked targets, identities and access
  decisions) and posts the file to VardrMap, which validates each case again. It accepts the file
  `draft` wrote or a bare JSON array of cases.

---

## `workspace` — local workspace metadata

```bash
vardrrunner workspace create "Local assessment"
vardrrunner workspace show <workspace-id>
vardrrunner workspace list [--limit 100]
```

These commands create and inspect inert metadata without a Map account, API key
or `--local` flag. Each create returns a new full workspace ID, label, creation
time and metadata schema version as JSON. Repeated labels do not overwrite an
existing workspace. Labels must be short printable text without credentials.

`list` discovers saved IDs and labels from the existing local workspace table as
a JSON array. It defaults to 100 records (1–1000), ordered by stored creation time
descending and ID ascending for ties. It opens an existing journal read-only;
an absent journal/table returns an empty array without initialization. Unknown
schemas or invalid selected rows refuse without migration or partial output.
Listing does not choose an active workspace, grant permission or contact Map.
Observed special journal objects (including FIFOs and directories) refuse before
SQLite opens them; dangling leaf links also refuse. Ordinary leaf links to regular
journals use the canonical connection boundary described above. Windows pins
database and ancestor names; POSIX retains a pathname precheck. Neither provides
a filesystem I/O deadline or a strictly non-mutating snapshot.

These create/show/list commands record metadata only. They do not configure scope,
approve a contract, select an active engagement, run a tool or enable a worker.
Existing connected commands retain their meaning and still require Map as
documented. Workspace state shares the existing local journal; `audit` continues
to inspect/export run evidence. Creating metadata alone grants no execution
permission: use the separate authorization/execution commands below, or the
distribution Mapless walkthrough for its container custody and transfer controls.
Run evidence export is not a complete workspace backup.

### Local Recon-to-Gate drafts

```bash
vardrrunner workspace draft-gate <workspace-id> --run <completed-recon-run-id> \
  --output NEW_PRIVATE_DIRECTORY
```

This local command reads a successful controlled finite Recon run in the selected
workspace. The existing artifact reader checks its retained hash, size and JSON
shape; plan/profile bindings and actual HTTP observations must match. It contacts
no Map service or target, creates no approval and consumes no execution authority.

The existing protected portable-export publisher writes `artifact.json` containing
a `vardr.gate-drafts/1` envelope, `audit.json` with original run provenance, and
`manifest.json` binding the redacted derivative. Source run/artifact/plan/tool hashes
and timing remain in the envelope. Drafts use `{name, description, spec}` entries
with only original observed HTTPS GET-root URLs; response bodies are not copied.
Identities and expected access remain empty, so the drafts cannot execute. Supply
reviewed identities, credential references, ownership/tenant boundaries and policy
in each `spec`, then use the existing separate authorization workflow. The command
does not infer those decisions from a successful HTTP response or queue work.

Output must be a new directory. Existing POSIX private-directory and native Windows
24H2+/fixed-local-NTFS export boundaries apply; unsupported hosts refuse rather than
fall back to another publisher. Journal reads may maintain ordinary SQLite sidecars;
this is not an immutable filesystem snapshot or a schema migration.

### Explicit native standalone Gate

```bash
vardrrunner workspace gate <workspace-id> --approval approval.json --contract contract.json \
  --plan plan.json --case case.json --execution execution.json --trust public-trust.json \
  --output NEW_PRIVATE_DIRECTORY
```

Direct native use requires Windows and the authorization runtime extra, plus
existing operator-selected public standalone trust, a signed human approval and
single-use contract bound to this workspace and the actual Runner identity. Use
the existing explicit file-based authorization workflow; this command creates no
keys, approvals or authority state. Missing/stale local authority fails closed.
Existing expiring reference grants with issuer `standalone` must cover every
referenced origin. No private approval key is accepted by this command.

The command requires terminal confirmation of the existing permission, records
the local run ID, and executes only the fixed HTTP Gate profile. It contacts no
Map service and needs no Map account/API token. Use `jobs stop <run-id>` for local
emergency stop; the owning native invocation confirms termination. Inspect and
export through existing `audit` commands. Output directories must be new; partial
files, uncertain PIDs and spent consumption remain for explicit reconciliation,
never automatic replay. Hashes establish recorded integrity, not host attestation.

Ordinary Linux/Docker invocation without the live native lifecycle-owner context
is refused. Use the distribution's separate `runner --controlled` adapter for its
documented container path, rather than invoking this command as a substitute. It neither
provisions an issuer nor runs general recon pipelines. Use the authorization
commands below for issuance and the distribution walkthrough for Full/Mapless
installation. See [support limits](limitations.md) for reference-trust and
verification limits. Existing connected commands are unchanged.

### Provision, authorize, execute and export

Install the existing authorization extra (`pip install 'vardrrunner[authorization]'`)
and provision an issuer once for the workspace and this Runner identity:

```bash
vardrrunner workspace authority-init <workspace-id> --output /PRIVATE_OPERATOR/issuer
vardrrunner workspace authorize <workspace-id> --authority /PRIVATE_OPERATOR/issuer \
  --case reviewed-case.json --execution execution.json --output NEW_PUBLIC_BUNDLE \
  --expires-in 900
vardrrunner workspace execute <workspace-id> --authorization NEW_PUBLIC_BUNDLE \
  --output NEW_EVIDENCE_DIRECTORY --export NEW_EXPORT_DIRECTORY
```

Use operator-selected native paths on Windows. `authority-init` creates a new
Ed25519 issuer using the existing authorization protocol, binds public trust to
the actual Runner/workspace and initializes local authority state. Its directory
must be separate from Runner configuration, journal and execution directories.
Keep that directory private and outside every tool/worker mount. The private key
is an issuer input only; neither execution nor export accepts it. A directory
separation check is not protection against another process running as the same
OS user. Container packaging must enforce the separate issuer mount boundary.

`authorize` hashes the selected verified Gate binary, compiles the unresolved
reviewed case, shows the exact HTTP scope and credential reference names, and
requires a terminal operator to type `APPROVE`. It approves expiring reference
grants for every contacted origin, without reading their secret values, and
issues one strict execution. `--execution` defaults to the existing bounded Gate
options; the approval/reference lifetime is 1–86400 seconds (default 900).
Reapproval changes reference-grant identity, so do not reapprove an in-flight
attempt. A stopped/revoked local authority is never silently reset.

The new bundle contains only `approval.json`, `contract.json`, `plan.json`,
`case.json`, `execution.json` and `trust.json`. They are public authorization
inputs, not a redacted shareable report: unresolved case data remains private.
Outputs are exclusive; interrupted issuance and partial directories stay for
inspection rather than being overwritten or replayed. The older explicit
`authorization` file interface and `workspace gate` flags remain supported.

`execute` uses the existing signed validation, single-use ledger, native process
control, expiring grants and journal. Optional `--export` calls the same
`audit export-run` redacted derivative after successful terminal execution. A
refused export does not undo execution or make the permission reusable. Use
`audit list --engagement <workspace-id>` and `audit show <run-id>` to recover the
recorded outcome. Unsupported process-control platforms still refuse; this CLI
adds no Linux process-group fallback or automatic worker. An explicitly issued
`--profile recon` bundle selects the separate [finite Recon](finite-recon.md)
consumer; it does not authorize general recon pipelines.

---

## `audit` — local execution evidence

Queue-driven jobs are recorded in `~/.vardrmap/runner-journal.sqlite3`. Audit commands are
local and never contact the backend:

```bash
vardrrunner audit list [--engagement <id>] [--since <iso-timestamp>] [--limit 100] [--json]
vardrrunner audit show <run-id>
vardrrunner audit export --output audit.json [--overwrite] [--engagement <id>] [--since <iso-timestamp>] [--limit 10000]
```

`list` shows recent lifecycle outcomes, `show` prints one full sanitized record, and
`export` atomically writes a versioned JSON document suitable for incident review or
retention. Records include target counts, sanitized tool settings, lifecycle timestamps,
failure categories, policy warnings, and artifact SHA-256/size. They exclude raw targets,
credentials, request bodies, and headers.

Choose a new output file or pass `--overwrite` to replace a previous export.
The journal and its SQLite sidecar files are protected even with `--overwrite`.

`--engagement <id>` (or `-e`) selects an exact local engagement or workspace ID.
It requires no Map connection, account or token. The filter combines with `--since`
before sorting and `--limit`; omitting it preserves the existing all-engagement
view. IDs are literal and case-sensitive, with no wildcard or whitespace
normalization. A missing match produces an empty history/export. This scopes the
existing sanitized metadata export; it does not copy artifact bytes, contracts,
credential state or a complete workspace backup, and grants no execution authority.

Completed runs write the same evidence to `manifest.json` beside the artifact. The SQLite
journal remains the recovery source of truth; manifests are portable run evidence.

<a id="audit-export-run--redacted-evidence-copy-partial-portability-candidate"></a>

### `audit export-run` — redacted evidence copy

```bash
vardrrunner audit export-run <run-id> --output NEW_EXPORT_DIRECTORY
```

Select one terminal journal run with no unresolved PID and a recorded artifact
hash/size. This explicit local command needs no Map connection or credentials.
Its artifact must be a regular, singly linked direct child of the recorded run
directory. The standard export accepts a `.json` file containing one unambiguous
JSON object. An Ordinary Jobs run with a retained authenticated request binding
also accepts its primary JSON Lines report from httpx, subfinder, dnsx, katana,
gau, ffuf, or naabu. The redacted derivative stores those objects in order as
`{"records":[...]}` in `artifact.json`, with the original bytes' hash and size
recorded in `audit.json`.

Both the source and the derivative fit the smaller of 8 MiB and the local
artifact limit, with JSON nesting limited to 12. A JSON Lines report can contain
up to 50,000 objects with a 512 KiB limit per line. Missing, changed, ambiguous,
or unbound artifacts are refused. Metadata export is available for other records.

The new directory contains exactly three files:

- `audit.json`: existing schema-1 sanitized source history, including the original
  artifact hash and historical paths.
- `artifact.json`: a separately serialized copy passed through central redaction.
  Original tool output stays untouched; decisions are not reclassified.
- `manifest.json`: existing schema 1 with relative paths, the exact copy's hash/size
  and a `redacted_export` warning linking its source hash. Source status is retained,
  including failed/partial outcomes; export does not complete or validate a run.

The output directory must be new and outside the source run. Supported POSIX
filesystems must provide directory-FD/no-follow operations and private modes.
Ancestor directories must be owned by root/current user, without group/other
write except trusted sticky directories. Writes use the opened new directory,
never replace files, and reserve the unchanged free-disk floor plus actual output
bytes. Failure retains partial files; do not infer a successful export from a
partial directory or a recorded source status alone.

**Native Windows export:** requires Windows 11 24H2+ and local fixed NTFS, using
the CreateDirectory2W/CreateFile3 APIs. Every ancestor must have an exact trusted owner
(current user, SYSTEM or Administrators). Reparse paths, unsupported namespaces,
sharing conflicts and unsupported owners refuse without fallback. New output ACLs
are protected and verified, and handles remain pinned through manifest publication.
These native requirements are separate from the distribution's redacted run-evidence
exports, which run inside Linux containers even on a Windows host. Existing Windows
execution and metadata commands retain their behavior.

The CLI converts output to a Python `Path` and resolves it for export. Dot and
repeated-separator spellings can normalize before adapter validation; this is
accepted normalization, not rejection of every raw argument alias. Security
checks apply to the resulting absolute path and actual no-redirect handle opens.
Direct adapter raw-string rejection tests do not prove CLI-token rejection.

The copied JSON formats are readable elsewhere, but no import, authority
restoration, archive encryption or independent provenance attestation is provided.
Central redaction is not a proof that all sensitive content was found; review the
copy before sharing it. Escaped lone Unicode surrogates may remain in JSON.

---

Automatic cleanup of old direct-run directories preserves every journal-linked
run, artifact and manifest. Unjournaled directories older than seven days are
eligible only where descriptor-relative deletion is supported. Windows, Python
3.10 and unsupported runtimes preserve old data; execution still works. Manage
retained data explicitly rather than assuming it will be removed automatically.

## `tools` — pinned, verified tool installs

```bash
vardrrunner tools install --all            # install, update or repair every pinned tool; safe to rerun
vardrrunner tools install httpx nuclei     # or name them
vardrrunner tools install httpx --force    # reinstall even if already verified
vardrrunner tools list                     # source, version, location of every tool
vardrrunner tools verify                   # re-hash managed tools; exit 1 on a mismatch
vardrrunner tools remove httpx
vardrrunner tools purge [--yes]            # delete every managed tool and tool data
```

Installs go to `~/.vardrmap/tools`, with a receipt in `~/.vardrmap/tools/tools.lock.json`.
Each tool is pinned in the package to an exact version and, per platform, a release archive
and its SHA-256. `install` downloads the archive over HTTPS, refuses it unless the hash
matches the pin, extracts only the expected binary, requires it to report the pinned
version, and moves it into place in one step. Anything that fails installs nothing.

The development toolkit image supplies Katana, DNSx, Naabu, httpx, Subfinder, FFUF, Nuclei and Gau from their pinned upstream versions with
patched dependencies, recorded as `verified source build` in tool details. It uses
the same managed binary hash checks. Native `tools install` still uses the pinned
upstream archive. See [container build provenance](container.md).

Container Gau also records four reviewed source substitutions for TLS, provider errors and extensionless JSON output.
Its detail adds `reviewed source patches`. An untrusted or
wrong-host provider certificate, initialization failure or fetch/decode error
fails the lookup through Runner's normal error path; valid empty responses still
work. The native Gau archive is excluded: `tools install gau` is refused, `tools install --all` skips it, and Runner will not execute a PATH or archive-installed Gau. See [support limits](limitations.md).

`install` is safe to rerun and reports what each tool needed:

| Result | Meaning |
|---|---|
| already installed and up to date | verified against its receipt at the pinned version; nothing downloaded |
| installed and verified | was not installed |
| updated from *x* | an older pinned version was replaced |
| repaired | the receipt's binary was missing or changed (antivirus, a partial copy), or a binary sat in the tools directory without a receipt |
| reinstalled and verified | `--force` on an install that was already good |

It ends with a one-line summary. With `--all` it also checks the tools it cannot install:
vardrgate (and nmap, only when `VARDRRUNNER_ENABLE_NMAP=1`) is reported as found on `PATH` or `MISSING` with where to get it. A
missing external tool is a warning, not a failure, because it only limits which job types
the runner can execute. Only a tool that fails to install makes the command exit 1.

| Tool | Managed | Notes |
|---|---|---|
| httpx, nuclei, subfinder, dnsx, katana | yes | |
| ffuf | yes | `.tar.gz` on Linux/macOS, `.zip` on Windows; single-file extraction. Also needs a [wordlist](#wordlists), which is not installed for you |
| gau | reviewed container source build only | Native archive install is refused, native `--all` skips it, and no PATH fallback is allowed; use the [container toolkit](container.md) |
| dalfox | yes | Binary sits one directory inside the archive, so the manifest records its path (`member`); extraction still copies exactly that one named entry |
| naabu | yes | port scans also need libpcap (Linux/macOS) or [Npcap](https://npcap.com) (Windows) |
| nmap | no | optional and unsupported: disabled unless `VARDRRUNNER_ENABLE_NMAP=1`; you install it yourself and accept its license terms. No image or installer carries it |
| vardrgate | no | install from the VardrGate repository |

**Resolution.** Gau requires the reviewed container source-build receipt. For other
tools, the runner uses a managed install when one exists and otherwise falls back
to `PATH`, which `tools list`, `status`, and `doctor` report as *unverified*. A managed
binary is re-hashed before its first use in each process and whenever it changes on disk;
one that no longer matches its receipt is **never executed** — the job fails with the
reason, and it does not fall back to a `PATH` copy.

**Antivirus.** Penetration-testing tools are often flagged by antivirus, which may block a
tool on launch and quarantine it. `install` detects a binary that disappears during its
version check and says so; `verify` reports a quarantined tool as missing. If you trust the
tools, an exclusion for `~/.vardrmap/tools` covers all of them.

---

## `run` — run a tool locally and upload results
```bash
vardrrunner run httpx     --engagement <id> [options]
vardrrunner run subfinder --engagement <id> [options]
vardrrunner run nuclei    --engagement <id> [options]
vardrrunner run nmap      --engagement <id> [--top-ports N] [--timing 0-4] [options]
vardrrunner run dnsx      --engagement <id> [options]
vardrrunner run naabu     --engagement <id> [--top-ports N] [options]
vardrrunner run katana    --engagement <id> [--depth N] [--js-crawl] [options]
vardrrunner run gau       --engagement <id> [--no-subs] [--providers otx,wayback]
vardrrunner run ffuf      --engagement <id> [--wordlist common] [--rate N] [options]
vardrrunner run dalfox    --engagement <id> [--worker N] [--delay MS] [--no-mining]
```
Executes the named tool, captures output into an atomically unique timestamp-prefixed run
directory under `~/.vardrmap/runs`, and uploads parsed results to the backend.
- `run nmap` — optional, off by default (`VARDRRUNNER_ENABLE_NMAP=1` and your own Nmap):
  safe-profile service discovery (normalizes URLs to hosts, never uses
  `-A`/`-O`/`-p-`/`--script`/`-T5`) → services API. Use `run naabu` for supported port discovery.
- `run dnsx` — DNS resolution; uploads the **resolvable** hosts as recon targets, so a later
  httpx/nuclei pass only probes hosts that exist.
- `run nuclei` — a managed nuclei keeps its templates under `~/.vardrmap/data/nuclei-templates`,
  so the whole install lives in one place `tools purge` can remove. A nuclei on your `PATH` is
  left with whatever template directory it already uses.
- `run naabu` — fast top-ports scan → open ports to the services API.
- `run katana` — crawls each target URL (staying on its root domain) and uploads every
  endpoint found as recon, with method, status, size, and content type. Response bodies
  are dropped before upload.
- `run gau` — passive: asks public archives (Wayback Machine, Common Crawl, AlienVault
  OTX, urlscan) for URLs they have recorded under each wildcard scope domain, and
  uploads them as recon. Nothing is sent to the target itself.
- `run ffuf` — active content discovery: fuzzes each target's **site root** for hidden paths
  and uploads the hits as recon. Targets collapse to roots first, so a recon table with
  twenty URLs on one host fuzzes that host once, not twenty times. See
  [Wordlists](#wordlists) — ffuf needs one, and a job names it rather than giving a path.
- `run dalfox` — XSS scanning. Uploads **candidates**, not findings: the report goes up as
  dalfox wrote it, and VardrMap stores each match as a scan item with `status: "new"`,
  keeping dalfox's own tier (`vulnerable`/`reflected`/`ast`/`informational`), detection
  method and confidence. Nothing in the runner re-grades a match or decides what is
  confirmed. Give it URLs that carry parameters — recon is the useful source.
- katana, gau, ffuf and dalfox upload large results in pieces under VardrMap's 2 MiB import limit.

#### Wordlists

ffuf reads wordlists from `~/.vardrmap/wordlists`, named without the extension:

```bash
mkdir -p ~/.vardrmap/wordlists
cp /usr/share/seclists/Discovery/Web-Content/common.txt ~/.vardrmap/wordlists/common.txt
ln -s /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt \
      ~/.vardrmap/wordlists/api-paths.txt        # a symlink is fine
vardrrunner run ffuf --engagement <id> --scope --wordlist api-paths
```

`--wordlist` and a queued job's `wordlist` take a **name** (lowercase letters, digits, `-`
and `_`), never a path. The name is resolved against this one directory on the machine
running the scan, so a job cannot name an arbitrary file for ffuf to read and replay at a
target; a path, a traversal, or anything else path-shaped is refused at queue time and again
before the subprocess starts. A missing or empty wordlist fails the job with a message naming
the file it expected. No wordlists ship with VardrRunner — their licences and sizes are the
operator's choice.

### Choosing targets
Every `run` command except `subfinder` and `gau` takes one target source (`subfinder` and
`gau` always read wildcard entries from the engagement's scope):

| Flag | Source |
|------|--------|
| `--scope` | In-scope assets from the engagement |
| `--from-recon` | Live recon items from the backend recon store |
| `--target <value>` | A single inline target |
| `--targets <path>` | A targets `.txt` file, one per line |

With `--from-recon`, `--limit` caps how many recon items are pulled (default 100 for
httpx/nuclei/katana/ffuf/dalfox, 500 for nmap/dnsx/naabu) and `--status-code` filters them by HTTP status
(httpx and nuclei only).

All sources are treated as untrusted. Empty entries are removed and duplicates collapsed;
targets containing control characters, whitespace, a leading option marker, non-HTTP URL
schemes, or URL credentials are rejected before a subprocess starts. Target files are
limited to 10 MiB. The same validation applies to backend data and pipeline handoffs.

### Per-tool options
| Command | Options |
|---------|---------|
| `run nuclei` | `--severity high,critical` · `--templates`/`-t <path-or-tag>` |
| `run nmap` | `--top-ports N` (default 100) · `--timing 0-4` (default 3; 5 is never allowed) |
| `run naabu` | `--top-ports N` (default 100) |
| `run katana` | `--depth N` (1-10, default 3) · `--js-crawl` (also parse JavaScript for endpoints) |
| `run gau` | `--subs/--no-subs` (default on) · `--providers` (any of `wayback,commoncrawl,otx,urlscan`; default all) |
| `run ffuf` | `--wordlist <name>` (default `common`) · `--extensions .php,.bak` · `--match-codes 200,301,403` (default: ffuf's own) · `--rate N` (1–1000, default 50) |
| `run dalfox` | `--worker N` (1–100, default 10; concurrent workers **per target**) · `--delay MS` (0–10000, per worker) · `--mining/--no-mining` (default on; discover extra parameters to test) |

`--yes`/`-y` skips the confirmation prompt on any of them.

**Rate and headers in queued jobs.** Jobs sent from VardrMap carry a config object, and two
keys there apply to the tools that send live traffic:

- `rate` — maximum requests per second, for `httpx`, `nuclei` and `katana` (1–1000). Left
  unset, each tool keeps its own default; `ffuf` keeps its separate always-on `rate` cap.
  Passed as `-rate-limit`. Use it when a program's rules cap request rate; VardrMap also
  applies a per-engagement ceiling when the job is queued.
- `headers` — custom request headers for `httpx`, `nuclei`, `katana`, `ffuf` and `dalfox`,
  as `{"Name": "value"}` or `["Name: value", …]` (e.g. an identification header a program
  asks researchers to send). Each is passed as its own `-H`. A header name must be an HTTP
  token and a value may not contain a control character, so a value cannot inject a second
  header or a request line. Up to 20 headers.

**ffuf's request rate is always capped.** It is the one tool here that puts sustained load on
a client's host, so `--rate` has a modest default and a ceiling of 1000, and there is no value
that disables it. The rate applies per target. ffuf also always runs with auto-calibration
(`-ac`): a host that answers every path with `200` would otherwise import thousands of
phantom endpoints into the shared recon store. A non-zero exit on any one target fails the
whole job rather than skipping that host, because a silent skip would report coverage the
engagement does not actually have.

**"Found nothing" and "outcome unknown" are different results.** A valid ffuf report with
an empty `results` array means no matches, and the job succeeds. A report that is absent,
unreadable or not the shape ffuf writes fails the job — otherwise a broken run would finish
green while recording that this host has nothing on it. A single malformed *entry* inside an
otherwise valid report is skipped instead, since the report parsed and one bad row should
not discard a long scan.

**`--limit` counts recon rows, not hosts.** Targets collapse to roots *after* the limit is
applied, so 100 recon URLs that all live on one host consume the default limit and fuzz a
single root. Raise `--limit`, or use `--scope`, when a recon table is dense on few hosts.

**Each target is probed once before it is fuzzed, because ffuf cannot say it was unreachable.**
Observed on ffuf 2.3.0: for a host that refuses the connection, ffuf exits `0` and writes a
valid, empty report — with `-s`, `-se` and `-sa` alike — so neither the exit code nor the
report can tell "there was nothing there" from "it could not look". The runner therefore sends
**one GET per target first**; if nothing answers, the job **fails** with the reason and **no
fuzzing traffic is sent**. Any HTTP answer counts as reachable, including `404`, `403`, `500`
and redirects (a redirect is not followed, matching ffuf). Connection errors, timeouts and a
failed TLS *handshake* count as unreachable. **An untrusted certificate does not**: pinned ffuf
2.3.0 does not verify TLS, and was checked against the real binary on a self-signed, an expired
and a hostname-mismatched certificate (it scanned all three), so the probe doesn't verify either
and a self-signed staging host is probed and scanned like any other. The probe sends one GET with
a fixed User-Agent and no credentials, cookies or body, which is what makes skipping verification
acceptable. (An earlier revision verified TLS on an untested assumption and would have failed
jobs on exactly those hosts.) A server too old or exotic for Python's TLS stack could still be
probed as unreachable while ffuf's Go stack would reach it; none has been observed.

The cost is one extra request per target, identified by `User-Agent: VardrRunner-reachability-probe`.
It closes the common case, not the window between the probe and the fuzz: a host that answers
and then drops during the run still yields whatever ffuf saw. Any one unreachable target fails
the whole job, like a non-zero exit, because skipping it would report coverage that does not
exist.

**dalfox's load is bounded in two places, because its concurrency multiplies.** `--workers`
is per target and dalfox scans several targets at once, so left at its own defaults (50 and
50) a job could put ~2,500 requests in flight at a client's host. VardrRunner pins
`--max-concurrent-targets` low and `--worker` caps the per-target half, making the ceiling
`worker × 5`. `--include-all`, `--include-request` and `--include-response` are never
passed: they attach a client's request and response bodies to every finding, which is not
something to ship to the backend as a side effect of a scan.

**dalfox's exit code carries information, so `run dalfox` does not treat every non-zero exit
as a failure.** dalfox exits `0` when the scan completed and found nothing, `1` when it
completed and reported findings, and `2` on an input, configuration or runtime error. `0` and
`1` are both a completed scan; anything else fails the job. Every other tool keeps the stricter
rule (only `0` succeeds). Treating `1` as an error, as this runner first did, failed the job
at exactly the moment dalfox succeeded in finding something, and the findings were never
uploaded. The exit codes were confirmed against dalfox 3.2.4, not only the documentation.

The outcome is decided from the exit code **and** the report together, and a report file
existing proves nothing:

| Exit | Report | Result |
|---|---|---|
| `0` | readable, no findings | **success**, a valid empty result |
| `1` | readable, with findings | **success**, uploaded as candidates |
| `2` (or any other) | anything, including a valid empty report | **failure** |
| `0` or `1` | absent, unreadable, not JSON, or no `findings` array | **failure** — outcome unknown |
| `1` | readable, but **no** findings | **failure** — dalfox claims findings it never wrote down |
| `0` | readable, but **with** findings | **failure** — the report contradicts the process |

The `2` row matters most: dalfox writes a perfectly valid, empty report when the target is
unreachable, so reading the file alone is indistinguishable from a clean scan. The last two
rows fail rather than guess which of the process and the report is right.

If dalfox flags its own scan as `incomplete`, the job summary says so: an incomplete scan that
found nothing is not evidence that there is nothing to find.

**These limits apply per execution, not across the engagement.** A job queued by a schedule
is an ordinary job: each run is a fresh ffuf or dalfox process with its own full allowance,
and nothing aggregates traffic across runs or across jobs that overlap. An hourly schedule
therefore means active scanning traffic every hour, indefinitely, for as long as the schedule
exists. ffuf's `--rate` and dalfox's `--worker`/`--delay` bound how hard one run pushes; they
do not bound how often runs happen.

### Target classification and local deny rules

Every resolved target is classified before any tool runs. Loopback, link-local and **cloud
instance-metadata** addresses produce an advisory warning:

```
⚠ 169.254.169.254 — cloud instance-metadata endpoint — reachable from inside the cloud
  network and commonly serves instance credentials
```

The classifier reports warnings. Configure a local deny rule to filter submitted targets
before a tool starts.

| Where | How |
|---|---|
| Config file | `"deny_targets": ["cloud_metadata", "10.0.0.0/8"]` in `~/.vardrmap/config.json` |
| Environment | `VARDRRUNNER_DENY_TARGETS=cloud_metadata,loopback` |

A rule is a class name (`public`, `private`, `loopback`, `link_local`, `cloud_metadata`), a
literal host, or a CIDR. The default local rule list is empty. Set
`VARDRRUNNER_ALLOW_DENIED_TARGETS=1` to override the rules; the override is recorded as a
`deny_override` job event. It is an environment variable rather than a flag so it also
applies to queued jobs executed through `jobs run`. The packet filter for ordinary
queued jobs enforces protected destinations independently of this setting.

### Target cap
A run aborts before executing anything if the resolved target count exceeds
`--max-targets` (default **500**), so a broad scope can't turn into a several-thousand-host
scan by accident. Pass `--max-targets 0` to disable the cap, or a higher number to raise
it. The cap applies to `run` and `pipeline run` alike, and it applies even with `--yes` —
`--yes` means "skip the confirmation prompt", not "ignore safety guards".

```bash
vardrrunner run httpx --engagement <id> --scope --max-targets 2000
vardrrunner run httpx --engagement <id> --scope --max-targets 0     # no cap
```

Every tool run is bounded by a timeout (default 1800 s; set `VARDRRUNNER_TOOL_TIMEOUT`); a
hung tool and its child-process tree are killed rather than blocking or continuing in the
background.

---

## `import` — import an existing output file
```bash
vardrrunner import nuclei --engagement <id> --file <path>
vardrrunner import httpx  --engagement <id> --file <path>
```
Pushes results from a tool output file (JSONL) you already have, without running the
tool. `-f` is shorthand for `--file`. Supported tools: `httpx`, `nuclei` — the two
formats the backend's file-import endpoint accepts. `subfinder`/`dnsx` are excluded
because they convert to httpx-format JSONL before uploading; `nmap`/`naabu` upload via
the services API rather than file import.

`import ffuf` was removed in v0.28.0; it had lingered in `--help` since v0.21.1 despite
always failing.

---

## `pipeline` — chain tools into one recon workflow
```bash
vardrrunner pipeline list                              # show available pipelines
vardrrunner pipeline run recon --engagement <id> [options]
```
A pipeline runs an ordered chain of tools. Each stage writes its discovered targets to a
local handoff file; the next stage reads from that file instead of pulling from the backend
recon store. This keeps the pipeline fast and consistent even when the backend is slow.
Built-in pipelines:

| Name | Chain |
|------|-------|
| `recon` | subfinder (enumerate subdomains from wildcard scope) → httpx (probe) → nuclei (scan) |
| `quick` | subfinder → httpx |
| `deep` | subfinder → **dnsx** (keep only resolvable) → httpx → nuclei |
| `ports` | subfinder → dnsx → **naabu** (fast port scan → services) |
| `content` | subfinder → httpx → **katana** (crawl live hosts) → **gau** (archived URLs for scope) |

Options for `pipeline run`:
- `--severity high,critical` — nuclei severity filter for the scan stage
- `--yes` / `-y` — skip the confirmation prompt
- `--continue-on-error` — keep going if a stage fails (default: stop)
- `--dry-run` — resolve first-stage targets and print the plan without executing any tool
- `--json` — emit a machine-readable JSON result (run ID, per-stage status/targets/elapsed)
- `--max-targets N` — per-stage target cap (default 500; `0` disables)

Each run prints an 8-hex run ID at start and end. Progress renders as a live table — one
row per stage, with a spinner while running and a final status icon (`✓` done, `✗` failed,
`⊘` no targets, `—` aborted) plus target count, result summary, and elapsed time. When a
stage stops the pipeline, the remaining stages are marked aborted immediately.

The pipeline preflights that every tool in the chain is installed, stops early if a stage
produces no targets (e.g. no subdomains discovered), and applies the same 500-target cap
per stage as the `run` commands.

---

## `jobs` — one-shot queue operations

```bash
vardrrunner jobs list     # show pending/running jobs for your account
```

From the Full installation directory, run `python3 vardrsec.py runner -- jobs run`
for ordinary queued jobs. The launcher starts a
dedicated Linux network namespace and installs packet rules before the queue is
processed. The rules protect host, metadata and control-plane addresses even
when a tool follows a redirect or resolves a name again. Full queued jobs also
block RFC 1918, shared address space (`100.64.0.0/10`), benchmark networks
(`198.18.0.0/15`), and IPv6 unique-local addresses (`fc00::/7`) by default.
An operator can authorize a private destination with `--network-grant` naming
one job and each exact address, TCP/UDP protocol and port. For example:

```json
{"job_id":"reviewed-job-id","destinations":[{"address":"10.20.30.40","protocol":"tcp","port":443}]}
```

```bash
python3 vardrsec.py runner --network-grant /private/network-grant.json -- jobs run
```

Resolve every authorized DNS answer into an exact grant entry before launch;
include any private redirect or later re-resolution destination that the job
is permitted to contact. The grant does not authorize a hostname or an entire
subnet. Private DNS resolvers also need exact UDP/TCP port 53 grants; Docker's
embedded resolver retains its narrow built-in exception. Additional
`VARDRRUNNER_PROTECTED_NETWORKS` ranges remain blocked unless an exact grant
opens a destination. The host, metadata endpoints and
installation control plane stay blocked to target tools. Runner keeps its
own Map connection separate from tool traffic. Ordinary queue execution
requires this enforcement backend. See the
[Full installation guide](https://github.com/VardrSec/VardrSec/blob/main/docs/installation.md).

`jobs run` auto-sends a heartbeat first, then for each pending job: claims it
(`POST /jobs/{id}/claim`), resolves targets, executes, and reports lifecycle events.
It does not leave a worker running or poll for future jobs.

Deploy a Runner with claim-bound upload support before enabling Map's matching
import enforcement. New Map versions return an upload capability at claim time;
Runner holds it only in memory and sends it on that job's import, service,
Gate-result and completion requests. It also claims jobs with no resolved
targets before marking them done. After a crash, Runner closes a claim-bound
artifact locally without replay and asks an operator to cancel the still-running
Map job because the capability is intentionally absent from the journal.
Older Map versions do not issue the capability, so this Runner temporarily
retains the earlier upload behavior until Map is upgraded.

Before claim, the runner validates the job schema, target shape/count, and free-disk
reserve. It enforces the artifact byte ceiling before parsing tool reports and before
upload. Line-based readers accept up to 100,000 physical lines and 2 MiB per line,
including its terminator. The ffuf and dalfox JSON readers stream at most 100,000
result entries, limit one JSON value to 2 MiB and nesting to 128 levels; these
reports are not line-delimited, and malformed UTF-8 fails as an unknown outcome.
Tool-produced JSONL is checked before upload: malformed JSON, invalid UTF-8,
non-finite numbers and non-object lines fail the job. Blank JSONL reports are
valid empty results, while reports advertising only unusable entries fail as unknown.
HTTPx and Nuclei uploads also require their primary target fields in each row.
Defaults are 500 targets, 100 MiB per artifact, 512 MiB
free, and one worker. `VARDRRUNNER_MAX_CONCURRENT_JOBS` may enable up
to eight workers across engagements; jobs belonging to one engagement always remain
sequential and each worker uses an isolated API client.

### How claim outcomes are reported

| Outcome | Behaviour |
|---|---|
| **Policy refusal** (`403`) | Includes stop-work, testing-window and configured-scope refusals. Runner prints `STOP-WORK — not running this job.` with the backend reason, emits a `blocked` event and runs nothing. The engagement's remaining jobs are skipped for the rest of the run; the next `jobs run` asks again. |
| **Claim race** (`409`) | Another runner won. Skipped quietly, **not** marked failed — the job is theirs to finish. |
| **Auth** (`401`) | Reported as `auth`. Run `vardrrunner login` with a valid key. |
| **Rate limited** (`429`) | Reported as `rate_limited`; retry with a later explicit invocation. |
| **Backend down** (`5xx`) | Reported as `backend_unavailable`; retry with a later explicit invocation. |
| **Anything else** | Reported as `unknown` and logged. The job is left pending. |

### Advisory policy warnings

The matching Map backend refuses queueing and claim when stop-work is active,
the recorded testing window is closed, or a resolved target violates configured
scope rules. Scope checks apply when rules exist. A refused claim starts no tool.

Legacy engagement/authorization status can still produce advisory warnings on a
successful claim. Runner prints them **before any tool runs**:

```
⚠ Engagement is not active
⚠ No authorization record
```

These status warnings do not block an otherwise permitted claim. They are also
emitted as a `policy_warning` job event for the backend Terminal. Direct commands
outside Map do not use its queue checks, and later policy changes do not
automatically terminate an already running legacy process. Controlled execution
has its separate permission-refresh and cancellation rules.

Recognized job types are the recon tools (`httpx`, `subfinder`, `nuclei`,
`dnsx`, `naabu`, `katana`, `gau`, `ffuf`, `dalfox`; `nmap` only when opted in) plus `vardrgate_api_test`, which runs a VardrGate API authorization
test via the local `vardrgate` binary and uploads the result to the job. See
[support limits](limitations.md).

For `vardrgate_api_test`, an identity credential may reference a secret instead of
embedding it — `value_env` (an environment variable on the runner) or
`value_keychain` (an OS-keychain account) — resolved locally at execution so the
secret never reaches the backend. A missing referenced secret fails the job. See
[support limits](limitations.md).

Before claiming such a job the runner refuses a case containing `${...}` anywhere and
any reference not approved with `credentials approve` for the job's engagement and
every origin the case contacts; the failure reason includes the approval command. The
pre-run preview lists each identity's reference names. The resolved job is passed to
`vardrgate run --literal-job`, which requires a VardrGate build with that flag. See
[support limits](limitations.md).

---

## Upgrading from 0.47.0 or earlier

0.51.0 removed the `daemon` and `service` cleanup commands. If an older version installed
a startup service, remove it once by hand. Upgrading does not remove it, and the
registration now calls a command that no longer exists.

| OS | Remove the startup registration |
|---|---|
| Windows | `schtasks /End /TN VardrRunner` then `schtasks /Delete /TN VardrRunner /F` |
| Linux | `systemctl --user disable --now vardrrunner.service`, delete `~/.config/systemd/user/vardrrunner.service`, then `systemctl --user daemon-reload` |
| macOS | `launchctl bootout gui/$(id -u) ~/Library/LaunchAgents/com.vardrsec.vardrrunner.plist`, then delete the plist |

A worker that is still running stops when you end its process; its leftover files
(`~/.vardrrunner.pid`, `~/.vardrrunner.log`, `~/.vardrmap/daemon.jsonl`) can be deleted.

---

## Exit behavior
- Commands requiring auth exit with a clear "Not set up. Run: `vardrrunner init`" message
  when no config is present.
- A missing or failing tool marks the corresponding job **failed** with a reason — the
  runner never silently skips work.

### Queued VardrGate integration

Queued jobs accept the backend's legacy `program_id` as the engagement ID.
Conflicting `program_id` and `engagement_id` fail before execution.
`config.timeout` is an integer from 1 to 86400 seconds and supplies Gate's
`execution.timeout_seconds` and the runner subprocess timeout. Conflicting
explicit timeouts are rejected.

For an internal API engagement, set `VARDRRUNNER_ALLOW_PRIVATE_TARGETS=1` in
the Full launcher's environment and supply that job's `--network-grant` with
each private destination. The environment flag opts Gate into its local
private-target policy; it does not open network packets. Loopback, metadata,
host, and installation-control addresses remain blocked by the queue packet
filter. Only the exact value `1` enables Gate's local option; backend job
config cannot enable it. VardrMap's stop-work switch still applies.

## API assessment guidance

Available in Runner 0.47.0. Reviewed identity preflight requires Gate v0.1.0 or
newer on the worker's `PATH`; install it from its checksummed GitHub release.

`list_api_playbooks(engagement_id)` returns a compact catalog; request one guide
with `get_api_playbook(engagement_id, playbook_id)`. The original v1.0 guides cover
ownership/tenant separation, privileged functions and evidence/retest/handoff.
Map must have the matching endpoints deployed and MCP needs a full-scope key.
A runner-only key intentionally cannot read engagement evidence or playbooks.
Malformed backend guidance raises an error rather than pretending it is empty.

`list_evidence` accepts optional job_id, case_id, identity_id (case-sensitive),
finding_id, limit (max 200) and offset. Use structured provenance, not similar
titles. Historical/manual provenance may be unknown. Lifecycle done is separate
from assessment.status; a conclusive assessment can contain violation candidates
and establishes neither independent verification nor full coverage.

The worker refuses a case changed at claim: review it and queue a new job. Gate
artifacts include case_hash for Map's binding. Use a matching Map backend with
case-bound assessment support; old artifacts upload with inconclusive assessments.
Local private-target opt-in remains required.

## Authorization file interface

`python -m vardrrunner.authorization --help` exposes separate opt-in `plan`,
`approve`, `state`, `issue` and `validate` contract utilities. Install the optional
`authorization` extra for Ed25519 signing/verification. Every file and journal
path is explicit; approval requires a terminal and operator review. Validation
does not run a tool. No approval command is exposed through MCP, and this module
does not enable a worker or change `vardrrunner` command behavior.
See the [contract specification](contracts/README.md) before using these utilities.
The native Windows `workspace gate` consumer above calls the shared guarded
runtime. The file interface itself never executes a tool; other guarded library
adapters are not general CLI execution paths. Guarded execution requires the
companion Gate request-guard capability from the compatible distribution pins; older Gate
binaries fail on the required flag before contacting a target.
The internal guarded adapter also refuses an expired launch after local preparation
and caps the process timeout by the signed execution contract's own expiry. No
legacy CLI option or behavior changes.

## Owned engagement capacity

### Explicit managed metadata reconciliation

`vardrrunner audit reconcile-managed RUN_ID` observes the original managed
association using the configured original enrollment and existing Runner identity.
It closes local metadata only for an exact authenticated terminal receipt, or a
durable local marker proving no claim RPC was invoked. It preserves artifacts,
spent counts, fences and consumption-ACK history. It performs no target work,
uploads, PID action or execution-token recovery. Unknown state stays held and a
nonzero exit reports remaining local holds. Normal `recover` keeps its existing
managed-run deferral. See [managed worker and recovery](managed-worker.md).

For a worker durably linked before claim-send, the command also recognizes the
exact server receipt for an irreversibly retired, unbound incarnation. This can
close only an untouched local claim intent as `not_claimed_by_retired_runtime`;
it grants no retry and never fabricates a contract or consumption acknowledgement.
Old unlinked intents and missing original credentials remain held.

The managed worker is a separately enabled distribution capability; ordinary
Runner startup, `jobs run` and direct/Mapless commands do not start it. Initial
worker/profile limitations and platform proof are in [lifecycle](worker-lifecycle.md).

For finite cumulative permission allocations, invoke
`jobs run --controlled --duration-budget 30`. Requires Map `0035durationbudget`
and explicit full-scope owner duration policy. Seconds are 1–86400. The window
starts before claim HTTP and covers later preparation and tool permission, using
the strictest signed/local/budget deadline. It does not bound preclaim review or
post-tool upload/finalization; existing graceful/forced cleanup is additional.
Unused allocations are never refunded. Combine independent flags only where
their profiles are supported. See [support limits](limitations.md) for timing and platform limitations.
Unknown owned attempts remain fenced; rerunning a command cannot reset their
allocated time or reopen their ownership.

For a separately configured cumulative target ceiling, invoke
`jobs run --controlled --target-budget`. Only fixed Gate request-guard cases are
supported. Counts distinct represented origins per attempt, including auxiliary
requests; repeats charge again. Requires Map `0034targetbudget` and explicit owner
policy. Missing/mismatched charge receipts refuse execution. Spent allowance is
never refunded or silently reset. This counts no arbitrary manual work and adds
no duration budget, worker or global RPS promise. Flags can combine with separately
configured concurrency and expiring-grant controls. See [support limits](limitations.md).

For separately configured Map engagement capacity, explicitly invoke
`jobs run --controlled --concurrency-budget`. Requires matching Map
`0033concurrencybudget` and owner/full-scope policy configuration while idle.
No fallback occurs without a reservation receipt. Slots count owned attempts
through finalization, not manual/direct work, requests, targets or duration.
Uncertain attempts retain slots. This enables no worker. Linux container execution
requires the distribution's guarded queue or lifecycle owner; bare native Linux
invocation cannot supply that context. Controlled ffuf jobs remain unsupported.
See [support limits](limitations.md) for limits.

## Expiring Gate reference grants

Issue an explicit grant in a separate namespace; this command reads no secret:

```text
vardrrunner credentials approve -e ENGAGEMENT --origin https://api.example.test --env GATE_OWNER --issuer https://map.example.test --expires-in 3600
vardrrunner credentials approvals --issuer https://map.example.test
python3 vardrsec.py runner -- jobs run --expiring-grants
vardrrunner credentials revoke -e ENGAGEMENT --origin https://api.example.test --env GATE_OWNER --issuer https://map.example.test
```

Use `--keychain ACCOUNT` instead of `--env NAME` for the local keychain provider.
TTL must be 1–86400 seconds; issuer and TTL are both required for issuance. Issuer
must match the configured Map base URL, including its deployment path. Standalone
uses issuer `standalone` and explicit `execute_gate(..., expiring_grants=True)`;
this adds no standalone CLI command.

Protected mode currently supports Gate cases only. Approve every reference for
every resource/setup/preflight/verification/reset origin. Literal credentials are
refused. `--yes` does not approve references or bypass expiry/revocation. Signed
human execution approval remains separate; reference grants do not approve work.

Combine with `--controlled` only where process-tree ownership is available: the
native Windows boundary or the distribution's guarded Linux queue/lifecycle owner.
Controlled ffuf jobs remain unsupported. Commands without the grant flag
and issuer options use the legacy namespace unchanged. No silent migration or
protected-mode fallback is provided.

Reapproval changes the UUID: use a fresh reviewed attempt rather than replacing
an in-flight permission. Revocation/expiry blocks new use, not an already launched
tool or provider credential. Use active cancellation to stop execution. Stale or
missing paired config/journal state and clock rollback fail closed. No automated
repair is provided. Ambiguous protected attempts retain their journal fence and
partial files for explicit operator review.

A guarded Gate `execution_in_progress` artifact is a local checkpoint. Normal
return rejects it as unfinished. Only trusted native confirmed stop may retain
its genuine observations in a separate cancelled copy bound to the reviewed case;
the original checkpoint bytes remain unchanged. This adds no publication retry,
stop proof, grace period or execution time.

### Offline worker-state inspection

`vardrrunner worker-state --journal PATH --identity PATH --runner-id UUID
--runtime-id UUID --runtime-sha256 SHA256 --admission-sha256 SHA256` requires all
six explicit selections. It reads existing local state offline, skips startup
cleanup only for this command, creates no identity or journal, and performs no
Map request, credential lookup, tool execution, migration or repair.

The closed `vardr.worker-state-audit/1` JSON has `status` equal to `retired`,
`empty_unissued` or `held`. Exit0 means a complete matching local audit with zero
global holds and one of the first two states. Exit1 means held. Incomplete,
unsupported, inconsistent or inspection-budget-exhausted state has `complete:false`
and null counts/holds; it never masquerades as zero. Inputs that fail the fixed
selection validators produce redacted JSON, without echoing their values.

`empty_unissued` requires the exact idle parent/cursor0 and no selections,
attempts, associated runs or claims. It supplies no physical stop or retirement
proof. `retired` requires the retained original-key-linked retirement observation;
earlier released job rows need not be rewritten as physically retired. Public
output contains only the selected UUIDs/digests, parent/cursor, counts, retirement
receipt digest and fixed status/reason fields. Identity labels/hostnames and raw
journal documents never leave the inspection.

For a claim whose reply was lost, a validated original retirement may
prove server sequence N+1 while the local cursor stays N, including zero.
The audit preserves validated released history and no-send tombstones; it creates
no acknowledgement, attempt or history entry.

The command has a cooperative 30-second inspection budget, SQL progress checks and
the existing 5-second SQLite busy wait. It imposes no healthy-history/job ceiling
and changes no execution, native or startup deadline. This is not a proven hard
wall for filesystem calls or JSON parsing. Normal SQLite read-only WAL handling
is retained and may create/change sidecars; no checkpoint or immutable fallback
is used. Identity input is bounded to 8192 bytes and rejects linked/reparse paths.

A lifecycle caller must explicitly hold when the installed image lacks this
inspection capability; missing output is not zero. This command reads state only.
Use the distribution's lifecycle controls to stop or re-enable a worker.

### Offline first-worker state inspection

`vardrrunner worker-bootstrap-state --journal PATH --identity PATH --runner-id UUID`
reads explicit absolute paths in the same state directory. It uses the existing
identity reader, read-only SQLite snapshot and full local-holds audit. The
closed `vardr.worker-bootstrap-audit/1` JSON is `clear` only for a complete
existing journal with zero global holds and no worker history. A missing
journal is held as `journal_not_initialized`, with no history or hold claims.
Incomplete or inconsistent state, and any prior worker history, remain held. No names,
hostnames, database values, secrets or paths appear in the JSON.

The helper skips startup cleanup, creates or migrates no database, and makes
no HTTP or credential request. Normal SQLite read-only WAL sidecars still
apply. Even `clear` is only a local fact; the distribution must independently
verify the complete original installation and no previous lifecycle effects.

### Explicit original worker reconciliation

`vardrrunner worker-reconcile --journal PATH --identity PATH --runner-id UUID
--runtime-id UUID --runtime-sha256 SHA256 --admission-sha256 SHA256` requires the
same six explicit selections as `worker-state`. It first performs that existing
identity/schema/binding and full-holds audit in one read-only snapshot. It skips
startup cleanup for the explicit worker inspection and reconciliation commands;
legacy commands keep their current startup behavior.

For an unretired runtime it selects the unique pending original proposal, otherwise
the exact issued history head. Ambiguous, missing or inconsistent associations are
held; it does not guess from a limited audit list or require the operator to recover
a local run ID from logs. The configured API origin must match the original run.
Existing environment/keychain/explicit plaintext credential policy applies only
after selection succeeds. At most one original-key authenticated
`POST /jobs/{job_id}/managed/observation` is made through the existing API transport.
There is no claim, consumption, upload, replay, grant change or execution.

Local writes reuse existing receipt reconciliation. A noncreating repository opens
the originally selected DB identity with SQLite `mode=rw`, checks current schema on
every connection and retains normal WAL handling. Missing/replaced DBs are held;
no identity/journal constructor, migration, repair or immutable fallback runs.
Exact association and pending/head priority are checked again before observation
and local metadata transactions. Existing Windows name pins remain; POSIX keeps
its observed-file checks, not a race-free open or OS sandbox guarantee.

A native stop can retain the stopped process's PID as audit metadata. Worker
retirement checks the exact terminal stop receipt, original contract, and
physical retirement together. It keeps the historical PID and receipt and
clears the temporary claim hold in the same transaction as retirement.

The closed `vardr.worker-reconciliation/1` JSON contains fixed status/reason,
complete flag, public binding, the one selected local run ID/sequence, reconciliation
state, remaining global holds and retirement receipt digest. `reconciled` requires
a fresh complete retired audit with zero global holds. `already_retired` and genuine
`empty_unissued` need no credentials or network. The latter is offline N/A, not
physical retirement evidence. These three states exit0; `held` exits1. Incomplete
facts have null holds/receipt. Raw rows, keys, token hashes and response bodies are
not output.

A nonempty parent0 cohort made entirely of validated no-send preclaim tombstones
uses the canonical lowest original run UUID as its one observation anchor. The
parent can retire only after exact original-key /4 claimNone, unbound last0 proof.
All original run/claim/selection rows stay unchanged; public counts stay nonzero.
This is never `empty_unissued` or an invented issued head. Cohort membership is
rechecked before POST and the parent transaction; any drift is held. Global holds
must be0 before parent retirement and in the final fresh audit. Unknown, mixed or
malformed state cannot enter this branch. Existing selected/head recovery retains
its original behavior. Missing original auth/receipt stays held without fallback.
This new command is a separate immutable-image capability;090/e8 images do not
provide it. Missing support must be held. Stop/re-enable and Linux/Desktop lifecycle
acceptance remain separate, unclosed gates; nothing is enabled automatically.

### One-shot local worker packaging

The explicit Linux/Docker local worker consumes the six-file public authorization
bundle through the native owner `--local` entrypoint. It runs one fixed Gate job,
with no Map credential or signing key. Ordinary `workspace gate` retains its
platform checks. Distribution owns the explicit overlay and optional evidence
copy from `/exports/result`; see [support limits](limitations.md).

For a Mapless installation, use `vardrrunner doctor --standalone --offline --json`.
`--standalone` omits Map credentials/authentication; `--offline` separately skips
release discovery. Local state, permissions and tool checks remain. The standalone
and platform profiles cannot be combined. Diagnostics do not authorize jobs.

### Queue review and portable provenance

Connected MCP `queue_job` and `queue_pipeline` create pending Map proposals, not
jobs. Set `authorization_contract_required: true` for a managed Gate proposal;
its later execution still needs the existing signed contract. Review exact inputs
in Map and approve there; the response remains
`queued: false` and requires operator approval. Follow `list_proposals` while
pending, then existing job/event reads after approval. Matching Map support for
these proposal kinds is required; an older backend fails closed with no direct
queue fallback. The MCP surface contains no approval tool. Approval queues work
without issuing a signed execution contract or granting indefinite authority.

Gate and finite Recon artifacts carry redacted reviewed-input structure and
recorded Runner/tool identity where available. An unknown version remains unknown.
The original case hash refers to the reviewed input, not the redacted derivative.
Credentials and request payloads may be omitted, with required operator inputs
identified. These exports are evidence for review, not runnable authority or a
claim that an independent reassessment occurred. Existing authorize/execute and
audit/export commands remain the execution and publication boundaries.
