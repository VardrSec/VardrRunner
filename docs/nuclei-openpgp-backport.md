# go-github OpenPGP backport provenance

This source backport preserves go-github's v30 API generation. It was first used
in the Nuclei v3.11.1 image build; Nuclei is no longer bundled in the toolkit.
It replaces the deprecated `golang.org/x/crypto/openpgp` import in go-github's
commit-signing implementation with `github.com/ProtonMail/go-crypto/openpgp`
v1.5.2. A nil primary/private key is rejected before invoking signing. No
algorithm, expiry, revocation or signature verification checks are disabled.
The signing entity's Go package type changes: this is a bounded compatibility
backport, not an unchanged upstream module or general-purpose SDK release.

DNSx, HTTPx and Naabu also consume this exact go-github revision. Their image
builds reuse the same verified source backport and run the signing checks
against each tool's actual module graph. Each binary retains its own original
and modified source, license, module metadata and test receipt. Merely moving
the deprecated implementation into a separate module is not a remediation.

## Exact inputs and source delivery

- Upstream module: `github.com/google/go-github/v30@v30.1.0`
- Upstream tag commit: `371b0007be89061b4cf899dc2083dd08e3912c14`
- Module checksum: `h1:VLDx+UolQICEOKu2m4uAoMti1SxuEBAl7RSEG16L+Oo=`
- Original Go proxy ZIP SHA-256:
  `34ccb01d56786a8f7eb876e82f33dc79034c9bd2ce863e182cae6544861a2a3d`
- Reviewed unified patch SHA-256:
  `59c13a21195b6669988125c561cbefd54e17924bdca79991ebc3f2e5f47ed8c3`
- Complete patched source tar SHA-256:
  `6d24aa8e6bba4ff67130061191de4a46c10bd4fabbe3cfca389eba666b4e571a`

`container/nuclei_openpgp.py` checks the original ZIP and reviewed file changes,
then verifies every changed file's before/after SHA-256. Its deterministic tar
contains the entire module source, including the original BSD license,
unchanged go.mod/go.sum, and modified/new tests. It has canonical member order,
modes and zero timestamps and is intentionally uncompressed to avoid compressor
version differences. The original ZIP, patch, source tar and separate license
are retained in each source-built consumer's provenance directory, together with
the main build module's final go.mod/go.sum and binary build information. Source
identity is independent of filesystem timestamps.

The main module declares exactly one local replacement at
`/src/go-github-v30-patched`. The image installer accepts this replacement only
for the specified module/version and only with the pinned source/patch evidence
and a successful test report. Arbitrary replacement paths or other module
replacements remain rejected. The installed receipt explicitly records the
local source patch and source hash; it does not invent an upstream `h1` checksum
for modified code. These hashes are integrity checks, not signatures.

## Build verification

Each bundled consumer runs the signing tests against its final module graph.
The installer requires signed-commit verification, a fresh-key roundtrip,
rejection of the expired upstream fixture, and a successful package result.

### Upstream signing fixture

The historical source manifest included the public upstream `testGPGKey`
fixture. The 3,525-byte armored block is byte-identical to
[upstream v30.1.0](https://github.com/google/go-github/blob/371b0007be89061b4cf899dc2083dd08e3912c14/github/git_commits_test.go),
SHA256 `83a86feece381d0bcb74be3c36914510e03188b81a34c3559fc56e65e1941cdd`.
This public test key expired in 2021; it is not an operational credential and
must never be used as one. The bounded compatibility tests require its rejection.

Only the exact historical commit/file/rule/line fingerprint is recorded in
`.gitleaksignore`. Full all-refs history scanning remains unchanged. No path,
rule, wildcard, future finding, or different key is exempted. The source preparation helper
reconstructs the unchanged fixture from the checksum-pinned upstream archive
rather than embedding its bytes in the source manifest.
