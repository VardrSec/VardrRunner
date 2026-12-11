"""Install the ordinary queue firewall in its disposable Linux network namespace."""

from __future__ import annotations

import ctypes
import json
import os
import re
import socket
import stat
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

from vardrrunner import egress_rules

GRANT_FILE = Path("/run/vardr-egress/grant.json")
RUNNER_ID = 10001
MANAGEMENT_GID = 10002
# Full queued jobs need an exact per-job grant before reaching private networks.
# Keep this in the queue bootstrap so standalone and Mapless policy is unchanged.
DEFAULT_PROTECTED_NETWORKS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "198.18.0.0/15",
    "fc00::/7",
)


def _optional_file(path: Path) -> bytes | None:
    if sys.platform != "linux":
        raise OSError("Queue input staging requires Linux")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Queue input must be a regular file")
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("Queue input exceeds 64 KiB")
    return raw


def load_grant(path: Path) -> tuple[str | None, list[tuple[str, str, int]]]:
    raw = _optional_file(path)
    if raw is None:
        return None, []
    return parse_grant(raw)


def parse_grant(raw: bytes) -> tuple[str, list[tuple[str, str, int]]]:
    data = json.loads(raw)
    if not isinstance(data, dict) or set(data) != {"job_id", "destinations"}:
        raise ValueError("Invalid network grant fields")
    job_id = data["job_id"]
    if not isinstance(job_id, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", job_id):
        raise ValueError("Network grant requires one exact job ID")
    destinations = data["destinations"]
    if not isinstance(destinations, list) or not 1 <= len(destinations) <= 256:
        raise ValueError("Network grant requires 1 to 256 destinations")
    grants = []
    for item in destinations:
        if not isinstance(item, dict) or set(item) != {"address", "protocol", "port"}:
            raise ValueError("Invalid destination in network grant")
        grants.append((item["address"], item["protocol"], item["port"]))
    return job_id, grants


def _addresses(name: str) -> list[str]:
    return sorted(
        {str(item[4][0]) for item in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)}
    )


def firewall(grants: list[tuple[str, str, int]]) -> str:
    url = urlsplit(os.environ["VARDRMAP_URL"])
    if url.scheme != "https" or not url.hostname or url.username or url.password:
        raise ValueError("The Full queue requires an HTTPS Map origin")
    map_addresses = _addresses(url.hostname)
    infrastructure = os.environ["VARDRRUNNER_INFRA_NETWORKS"].split(",")
    protected = list(DEFAULT_PROTECTED_NETWORKS) + [
        value for value in os.environ.get("VARDRRUNNER_PROTECTED_NETWORKS", "").split(",") if value
    ]
    addresses = subprocess.run(
        ["/usr/sbin/ip", "-j", "address", "show"],
        capture_output=True,
        check=True,
        timeout=5,
        text=True,
    )
    for link in json.loads(addresses.stdout):
        for address in link["addr_info"]:
            infrastructure.append(address["local"])
            if "broadcast" in address:
                infrastructure.append(address["broadcast"])
    for family in ("-4", "-6"):
        result = subprocess.run(
            ["/usr/sbin/ip", "-j", family, "route", "show", "table", "all"],
            capture_output=True,
            check=True,
            timeout=5,
            text=True,
        )
        infrastructure.extend(
            row["gateway"] for row in json.loads(result.stdout) if "gateway" in row
        )
    for name in ("host.docker.internal", "gateway.docker.internal"):
        try:
            infrastructure.extend(_addresses(name))
        except socket.gaierror as exc:
            # Native Linux Engines need not publish Desktop aliases.
            if exc.errno not in (socket.EAI_NONAME, socket.EAI_NODATA):
                raise
    resolvers = [
        fields[1]
        for line in Path("/etc/resolv.conf").read_text().splitlines()
        if len(fields := line.split()) >= 2 and fields[0] == "nameserver"
    ]
    return egress_rules.ruleset(
        protected, grants, map_addresses, url.port or 443, resolvers, hard_protected=infrastructure
    )


def drop_privileges() -> None:
    if sys.platform != "linux":
        raise OSError("The ordinary queue firewall requires Linux")
    libc = ctypes.CDLL(None, use_errno=True)

    def prctl(option: int, arg: int) -> None:
        if libc.prctl(option, arg, 0, 0, 0) != 0:
            number = ctypes.get_errno()
            raise OSError(number, os.strerror(number))

    prctl(38, 1)  # PR_SET_NO_NEW_PRIVS
    # Drop the entire bounding set while CAP_SETPCAP is still effective.
    for capability in range(int(Path("/proc/sys/kernel/cap_last_cap").read_text()) + 1):
        prctl(24, capability)  # PR_CAPBSET_DROP
    os.setgroups([])
    os.setresgid(RUNNER_ID, RUNNER_ID, MANAGEMENT_GID)
    os.setresuid(RUNNER_ID, RUNNER_ID, RUNNER_ID)
    prctl(4, 0)  # PR_SET_DUMPABLE: same-UID tools cannot inspect the controller.
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    if any(int(status[key], 16) for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")):
        raise RuntimeError("Network bootstrap retained Linux capabilities")
    if (
        status["NoNewPrivs"].strip() != "1"
        or os.getgroups()
        or os.getresuid() != (RUNNER_ID,) * 3
        or os.getresgid() != (RUNNER_ID, RUNNER_ID, MANAGEMENT_GID)
    ):
        raise RuntimeError("Network bootstrap failed to assume the Runner identity")


def install() -> str | None:
    if sys.platform != "linux" or not sys.flags.isolated or os.geteuid() != 0:
        raise ValueError("Use the isolated Linux queue bootstrap")
    job_id, grants = load_grant(GRANT_FILE)
    subprocess.run(
        ["/usr/sbin/nft", "-f", "-"],
        input=firewall(grants),
        text=True,
        env={"PATH": "/usr/sbin:/usr/bin"},
        check=True,
        timeout=10,
    )
    drop_privileges()
    return job_id


def load_job_environment() -> None:
    raw = os.environ.pop("VARDR_QUEUE_INPUT_JSON", None)
    if raw is None:
        return
    if len(raw.encode("utf-8")) > 65536:
        raise ValueError("Queue environment exceeds 64 KiB")
    values = json.loads(raw)
    reserved = {
        "VARDRMAP_URL",
        "VARDRMAP_API_KEY",
        "VARDR_QUEUE_INPUT_JSON",
        "VARDRRUNNER_INFRA_NETWORKS",
        "VARDRRUNNER_PROTECTED_NETWORKS",
        "REQUESTS_CA_BUNDLE",
        "PATH",
        "HOME",
    }
    if not isinstance(values, dict) or any(
        not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", name)
        or name.upper() in reserved
        or name.upper().startswith(("LD_", "PYTHON"))
        or not isinstance(value, str)
        or "\x00" in value
        for name, value in values.items()
    ):
        raise ValueError("Invalid staged queue environment")
    os.environ.update(values)


def main() -> None:
    if sys.argv[1:3] not in (["jobs", "run"], ["jobs", "run-request"]):
        raise SystemExit("Use the guarded Full installation queue launcher")
    try:
        job_id = install()
        load_job_environment()
    except (
        KeyError,
        TypeError,
        ValueError,
        OSError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as exc:
        raise SystemExit(
            f"Ordinary queue network protection failed ({type(exc).__name__})"
        ) from None

    # Import the application only after dropping privilege. Keep the manager in
    # this interpreter. On exec the kernel replaces a child's saved GID with its
    # effective (ordinary) GID, so tools cannot mark a management socket.
    from vardrrunner import egress_context, queue_process_owner
    from vardrrunner.cli import app

    egress_context.activate(job_id, os.environ["VARDRMAP_URL"])
    if sys.argv[1:3] == ["jobs", "run-request"]:
        with queue_process_owner.activate():
            app(prog_name="vardrrunner")
    else:
        app(prog_name="vardrrunner")


if __name__ == "__main__":
    main()
