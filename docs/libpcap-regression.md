# Toolkit libpcap regression checks

The toolkit rebuilds upstream libpcap 1.10.7 for Trixie from checksum-pinned
Debian source. Its upstream CHANGES identifies CVE-2026-0799 (scratch register
bounds) and CVE-2026-6554 (backward jump termination) as fixed in this release.
Debian's Trixie tracker still describes its unmodified 1.10.5 package as affected;
that package-version finding alone does not test this locally rebuilt payload.

Container smoke now runs seven offline interpreter cases against the actual
loaded shared library: accept/valid-register controls, four invalid register
load/store variants, and a backward self-jump. Every case runs in its own process
with 2 CPU seconds, 128 MiB address space, zero core dumps and a 5-second parent
timeout. The container has no network, no capabilities, a read-only filesystem,
192 MiB memory and a 32-process limit. No capture device is opened or packet sent.

The check reports each verdict, the loaded library's path, SHA-256 and version,
the installed package version, and the process UID. A failing case, timeout,
signal, missing library or changing library identity fails the check.
