# Execution and support limits

## Execution modes

Legacy manual `jobs run` and direct commands are not equivalent to controlled
execution. The matching Map backend enforces stop-work, recorded testing windows
and configured target scope when queueing and claiming jobs. Scope checks apply
when rules exist; legacy engagement/authorization status remains advisory.
Commands invoked directly outside Map are not governed by those queue checks, and
a later policy change does not automatically terminate an already running legacy
process. Runner's local restrictions still apply. Controlled and managed jobs
must also satisfy their signed plan and execution limits. Review the selected
workflow rather than assuming every command enforces the same boundary.

Normal startup is inert. Explicitly enabled managed availability does not grant
job authority: each job must independently satisfy its contract, local credential
grants, target/duration/concurrency limits and cancellation controls.

Host suspend/resume behavior is not verified. Do not rely on execution deadlines
across suspension. Remote stop cannot be assumed instantaneous while disconnected.
Preserve unknown claim/result/finish state and use original-run reconciliation;
never reconstruct a lost capability or replay uncertain execution.

The trusted host's exit report is a trust boundary: a compromised host can falsely
report an incarnation stopped and prematurely release accounting. Host reporting
secrets must not be mounted into the worker or confused with execution credentials.

## Platforms and storage

Full and Mapless run Runner inside Linux containers. The distribution's
[platform guide](https://github.com/VardrSec/VardrSec/blob/main/docs/platforms.md)
lists tested hosts and installation requirements. Those host-platform results do
not establish universal VPN, split-DNS, reconnect, raw-packet or macOS Docker support.

Native Windows redacted export requires Windows 11 24H2+ and a local fixed NTFS
volume; see the [export requirements](cli.md#audit-export-run--redacted-evidence-copy).
Redacted run-evidence exports inside a distribution container use the Linux path instead.
Linux controlled execution requires the guarded queue or lifecycle owner provided
by the distribution. A direct native command, environment flag or public admission
file does not replace that boundary. Controlled ffuf jobs remain unsupported because
their in-process HTTP preflight has no active cancellation boundary.

The standalone controlled Recon profile is finite DNS-A followed by approved
original-host HTTPS/443 GET-root work. Broader discovery and automatic execution
of suggested Gate cases are not implied. Evidence hashes provide correlation and
integrity checks, not proof of vulnerability detection or a trustworthy host.

Use the matching source-built distribution for documented Full/Mapless workflows;
published Python packages can contain a different feature set. Tool availability
and passing component tests do not establish that every scan mode is supported.
Keep authorization, local secrets, user data and safety warnings intact when
updating an installation.
