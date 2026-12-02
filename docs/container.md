# Container packaging (development)

The VardrSec Compose distribution uses a Linux Runner container. Native
installation remains supported, especially for host VPNs, OS keychains and tools
requiring host networking. This source build is not a published distribution image.

For a complete installation, follow the distribution's
[Full guide](https://github.com/VardrSec/VardrSec/blob/main/docs/installation.md)
or [Mapless guide](https://github.com/VardrSec/VardrSec/blob/main/docs/mapless.md).
Those paths select compatible component pins, retain installation state and handle
trust or standalone issuer custody. The component-only builds below are for
development; they are not an alternate installation or update procedure.

Run the build examples below with a Docker builder targeting `linux/amd64`.
The core and toolkit images both use amd64 glibc packages.

```sh
docker build -t vardrrunner:local .
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges vardrrunner:local
```

The default command prints help and exits. The image runs as UID/GID 10001 and
contains the Runner CLI only: no Gate or scanning binaries, browser, wordlists or
templates are bundled. Missing tools remain visible in doctor; this image alone
does not satisfy full installation acceptance. An optional `toolkit` target adds Gate, libpcap (for naabu) and checksum-verified managed
tools. Nmap is deliberately not installed. Python/Debian Trixie and the Gate Go build image use reviewed base digests.
The shared base applies targeted apt/libapt and zlib security upgrades from the
existing Trixie repositories and refuses package versions below the reviewed
security floors. Python dependency ranges and apt packages still resolve during
builds, so this is a development build; immutable published releases and reproducibility remain
separate work. Native Runner's Python support and state paths are unchanged.

Persist `/home/runner/.vardrmap` in a named volume; it contains configuration,
identity, journal, evidence, managed tools and data. Never remove it during normal
stop/update operations. Bind mounts must already be writable by UID 10001.

```sh
docker volume create vardrrunner-state
docker run --rm --cap-drop ALL --security-opt no-new-privileges \
  --mount source=vardrrunner-state,target=/home/runner/.vardrmap \
  -e VARDRMAP_URL -e VARDRMAP_API_KEY \
  vardrrunner:local doctor --platform --offline --json
```

Set the two variables securely in the invoking environment; never put keys in a
Dockerfile, image build argument or committed Compose file. Environment credentials
are visible to Docker administrators. Containers do not inherit the host keychain.
VardrGate credential references are approved with `credentials approve` run in a
container that mounts the same state volume; approvals are stored there by name
only. Tool processes receive an allowlisted environment.
Do not mount a host home directory or Docker socket. No ports need to be published.

Use an HTTPS backend URL reachable **from the container**. `localhost` refers to
the container itself. For a private CA, mount its public CA bundle read-only and
set `REQUESTS_CA_BUNDLE` to that container path; never mount a CA private key or
disable certificate verification. Certificate trust enrollment and proxy routing
are owned by the distribution's separate HTTPS setup.

`--offline` skips release discovery, but still contacts the configured backend.
Diagnostics never run scans. Use the Full installation's guarded launcher
to process reviewed queued work. Container networking may not reach host-only or VPN targets; verify
the intended route before execution. Raw-packet tools are not supported by the
capability-free baseline; do not solve missing capabilities with `--privileged`.

Back up the state volume while no Runner command is executing. Restore with
UID/GID 10001 ownership. Container removal preserves the named volume; explicit
volume deletion destroys the stored state and evidence.

## Tool-enabled target

Supply a separate Gate source checkout at the distribution's tested commit:

```sh
docker build --target toolkit --build-context gate=/path/to/pinned-gate -t vardrrunner:toolkit .
```

The default `core` target remains CLI-only and needs no Gate context. `toolkit`
compiles Gate and retains eight managed tools. Nuclei is separately operator-installed.
Dalfox uses the existing verified archive installer. Katana, DNSx, Naabu, Gau,
HTTPx, Subfinder and ffuf use Go-checksummed upstream source with Go 1.27.4.
Reviewed overrides
include x/net 0.62.0 and compress 1.20.2 and Brotli 1.2.7; Katana selects pgx 5.9.2 and Naabu
selects x/crypto 0.58.0. Per-tool versions and overrides are recorded in the
Dockerfile and retained build provenance. Naabu enables CGO and uses libpcap-dev only
in its build stage. The toolkit runtime installs the locally rebuilt libpcap
1.10.7 Debian package and retains its source-delivery files under
`/usr/share/doc/libpcap0.8t64/vardr-source/`. This adds
no raw-socket privileges; bounded TCP-connect operation remains unprivileged.
These remediate bundled runtime/dependencies. Native archive pins and installation
are unchanged.

Gau 2.2.4 also selects logrus 1.9.3 and fasthttp 1.34.0 plus four reviewed source
substitutions: enable normal provider TLS verification, make initialization/
worker errors exit nonzero, and retain extensionless URLs in JSON output.
Valid empty provider results remain successful.
The original module checksum/revision and original/patched file hashes are
recorded separately from the honestly marked `(devel)` main module. Its upstream
license is retained. Status adds `reviewed source patches`; a failed binary hash
still blocks execution. Native archive installation does not acquire these fixes.
See the [support limits](limitations.md) for platform boundaries.
It sets `VARDRRUNNER_TOOLS_DIR=/opt/vardrtools`; that directory and its
integrity receipt are root-owned image content and remain visible when a state
volume is mounted. This environment setting affects only tools, not credentials,
identity, journal, evidence or data. Rebuild the image to repair/update bundled
tools; an unprivileged runtime cannot overwrite them. Native installations retain
`~/.vardrmap/tools` when the override is absent.

Each source-build receipt explicitly records source origin, module checksums, compiler,
binary SHA256 and hashes of retained `provenance/TOOL/` build metadata. It does
not claim an upstream archive checksum. Ordinary managed verification still hashes
the executable and fails closed on tampering; status reports `verified source
build`. The helper is restricted to the root image-build directory and is removed
from the final image.
Nuclei is excluded from the toolkit; its optional installation is described below.
Other tool vulnerabilities, release provenance and
broader mode acceptance remain open. No release image is published.

The toolkit places XDG configuration in `.vardrmap` and cache in
`.vardrmap/tool-cache`, inside the persistent user-owned state volume. Its legacy
`~/.config` path links to `.vardrmap` for clients such as Katana that ignore XDG.
The link targets the existing volume root, so existing volumes need no migration.
Build-time version probes may initialize root-owned defaults; those defaults are
removed before selecting the runtime user. This keeps Katana
clients writable as UID 10001 without changing native/core paths or making
`/opt/vardrtools` writable. Review each tool's separate provider credentials and
data requirements; this does not certify every mode.

Wordlists, nuclei templates, headless browser support and raw-packet capabilities
are separate operator requirements. Bundled binary availability does not prove
that every scan mode works. No target requests run during image startup.


### Optional Nuclei

Nuclei is no longer bundled in new toolkit images, including their use by Full
and Mapless. Runner's Nuclei commands, jobs, parsers and native pinned installer
remain available. Existing native binaries, templates, credentials and state are
not deleted. Missing Nuclei is reported by doctor; select another available tool
or install Nuclei before choosing a Nuclei job. This packaging change does not
clear the other Community publication gates.

For a native installation, explicitly run `vardrrunner tools install nuclei`.
The existing installer checks the pinned archive hash and verifies managed binaries
before use. This downloads upstream's archive; it does not apply the container's
former source backports or establish security clearance for that archive.

For container use, obtain and verify your own compatible Linux/amd64 Nuclei binary
on the host, then add a read-only file mount to the existing Runner invocation:

```sh
--mount type=bind,source=/absolute/path/to/nuclei,target=/usr/local/bin/nuclei,readonly
```

The source must be an executable file, not a directory or Windows binary.
Full/Mapless's distribution installer does not support additional mounts; do not
edit its shipped Compose files or bypass its model checks. Until a separately
reviewed distribution opt-in exists, use the supported native Runner installation
for optional Nuclei work (connected to Map where applicable). The mount above is
for component-level container use only, not a qualified Full/Mapless extension.
Do not make `/opt/vardrtools` writable or replace the managed-tool directory. Runner uses its
existing PATH fallback only when there is no managed Nuclei receipt; doctor
honestly reports that supplied binary as an unverified PATH copy. A failed managed
receipt remains an error and never falls back. The operator owns the binary's
provenance, notices and updates. Optional container Nuclei is not qualified by the
default toolkit checks; no scan runs merely by mounting it.

### Go source download reliability

Go source-build stages set `GODEBUG=http2client=0` so module-proxy and checksum-database
requests use HTTPS over HTTP/1.1. Repeated independent CI builds hit upstream HTTP/2
`INTERNAL_ERROR` streams at both services. The proxy remains `https://proxy.golang.org`,
the public checksum database stays enabled, and TLS verification is unchanged. Every
source receipt and binary hash is still checked. The setting belongs only to builders;
the runtime image does not inherit it, so tools retain their HTTP/2 support. Container
CI verifies that the final toolkit has no `GODEBUG` environment override.

## Explicit MCP review sessions

The development `toolkit` target includes the existing optional MCP SDK alongside
the authorization extra; `core` stays lean. Nothing serves MCP at startup. Invoke
`mcp --standalone` explicitly for local workspace/run metadata without Map,
queueing, execution or file-export tools. The connected MCP surface still needs
its documented Map configuration and operator-approved proposals.

MCP uses raw stdio: keep stdin open (`-i`) and do not allocate a TTY (`-t`).
For example, after the toolkit build above, use the existing state volume:

```sh
docker run --rm -i --network none --user 10001:10001 --cap-drop ALL \
  --security-opt no-new-privileges \
  --mount source=vardrrunner-state,target=/home/runner/.vardrmap \
  vardrrunner:toolkit mcp --standalone
```

For Full or Mapless installed by VardrSec, configure an MCP client to invoke the
canonical Python entrypoint directly: `python3 /path/to/VardrSec/vardrsec.py runner
-- mcp --standalone` (Windows: the installed Python executable with the same
script arguments). The existing installed image/project and named state volume
are selected; avoid PowerShell text pipelines for raw protocol bytes.

This is an explicit **exclusive CLI read/review session**. The distribution's
installation lock is preserved: close the MCP client before canonical issuer,
execution or maintenance commands. Concurrent MCP/canonical commands are not
claimed. No service, published port, Docker socket, privilege or automatic worker
enablement is added. The existing container smoke workflow uses the SDK to
initialize, list the two local tools and inspect an empty fresh container; it sends
no target requests and mounts no existing data. SDK context exit closes the session
and removes its ephemeral `--rm` container.

## License files

The installed Python package includes `vardrrunner/THIRD_PARTY_NOTICES.txt` in
both native wheels and container images. It records top-level managed-tool
notices only. The toolkit also retains Gate's Apache-2.0 license at
`/usr/share/licenses/vardrgate/LICENSE`. These files do not establish complete
transitive notices or corresponding-source delivery.

## Source-built Go tool notices

Each source-built Go tool retains `GO-LICENSE` and `dependency-notices.tar.gz`
under `/opt/vardrtools/provenance/TOOL/`. The existing `source.json` records their
SHA-256 hashes alongside build information and module checksums. The compressed
archive preserves legal text paths from that builder's downloaded Go module
cache; it may include modules beyond those linked into the binary. It is retained
as data and is never extracted or executed by Runner. Existing regular-file and
size limits apply. This collection does not establish license compatibility,
complete dependency notice coverage or corresponding-source delivery.

For each binary, use its `build-info.txt` to identify the linked module paths and
versions, then match them to notices retained in that image. A notice in another
tool's archive can cover the same module at the same version.

The earlier toolkit bundled Nuclei. Its Censys dependency is documented in the
[historical notice review](https://github.com/VardrSec/VardrRunner/blob/e19ed1ff14a301e7b52647112ad38a7184bb1846/docs/linked-go-notice-review.md).

## Toolkit libpcap source

The toolkit retains Naabu and upgrades its dynamically linked libpcap runtime
to a source rebuild of Debian 1.10.7-1 on the existing Trixie ABI. No unstable
repository or binary packages are added. Build-only packages stay in a discarded
stage; the CLI-only core target does not install libpcap. Runtime UID,
capabilities, network configuration and tool binaries are unchanged.

`/usr/share/doc/libpcap0.8t64/vardr-source/` retains original and modified Debian
source, recipe, build metadata, provenance and `SHA256SUMS`. Existing package
copyright files remain installed. To export just this source from the Runner
checkout, choose a new output directory outside the checkout:

```text
docker build --target libpcap-source-delivery --output type=local,dest=../libpcap-source .
```

All four source inputs are hash-pinned. The retained upstream signature file is
not an assertion that signer trust was verified. This source delivery covers
libpcap; it does not clear all remaining runtime vulnerabilities or licenses.

## Dalfox dependency notices and source

The Runner Python package also contains
`notices/dalfox-3.2.4-notices.tar.gz`. It accompanies the existing checksum-pinned
Dalfox binary in native packages and container installs without changing its
bytes or installation behavior. The archive is inert data; Runner never
extracts or executes it.

The archive retains the exact upstream Cargo.lock, declared dependency licenses,
source URLs/checksums, available legal texts and attribution, and the four
unmodified MPL-2.0 dependency source archives. `manifest.json` maps each retained
notice to its source and SHA-256; `SHA256SUMS` covers delivered files. Sources were
checked against the upstream lockfile before collection. Root workspace notices
use the exact VCS commits recorded in the crate archives.

The lockfile includes optional and other-target dependencies; it does not prove
what the upstream binary links. The Android-only verifier dependency's full
grant text was not located; Android is outside Runner's supported platforms.
This collection does not establish complete toolchain/base-image source delivery
or license compatibility. Keep the existing top-level notices and package
copyright files alongside it.

## SQLite source delivery

The runtime image rebuilds Debian SQLite 3.54.1 source with Trixie's build-only
Tcl 9.0 dependency. Upstream executable source, the legacy `libsqlite3.so.0`
SONAME and Debian feature flags are retained. No unstable repository/binary
package is installed. Only `libsqlite3-0` enters the runtime; its only runtime
dependency is libc6. Existing application roles and privileges are unchanged.

`/usr/share/doc/libsqlite3-0/vardr-source/` contains original and modified Debian
source, build metadata, the image recipe, provenance and `SHA256SUMS`. Existing
package copyright remains installed. The four upstream inputs are hash-pinned
to Debian's immutable snapshot. This covers SQLite, not every image component.
A `sqlite-source-delivery` build target exports the same materials separately.

## Original Go dependency sources

The Python package retains `notices/go-module-sources.tar.gz` beside the Dalfox
notice/source archive. It supplies 17 original Go module source versions with
checksums and metadata. These are inert source ZIPs, not installed or executed
code. Cache supersets and dual-licensed material remain explicitly identified;
this archive is not complete compiler/base-image source or legal acceptance.

## ncurses source delivery

The image backports the upstream `infocmp` analysis-copy bound for
CVE-2025-69720 to Debian's existing Trixie source. Only `ncurses-bin` is
installed; the existing ncurses and libtinfo libraries remain unchanged.
Original/modified Debian source, the patch, build metadata and checksums are
retained in `/usr/share/doc/ncurses-bin/vardr-source/`. The
`ncurses-source-delivery` build target exports the same source materials.
No unstable binary packages or repositories are introduced. A custom package
version does not itself resolve version-based scanner findings.

## util-linux source delivery

The image rebuilds the existing Trixie util-linux source with the remaining
upstream stable mount-hook, source-resolution and descriptor-close-on-exec
security changes. Existing Debian patches are retained; upstream's missing
header and corrected symlink-resolution flag are included. Runtime ABI and
feature configuration remain unchanged. `mount`, `util-linux` and their five
exact-version sibling libraries are replaced together, preserving Debian
dependency constraints. Other build products remain in the builder.

`/usr/share/doc/util-linux/vardr-source/` retains original/modified Debian
source, patch identities, build metadata, recipe and checksums. Existing
package copyright remains installed. The `util-linux-source-delivery` build
target exports the same materials. A custom package version does not itself
clear vulnerability findings.
