"""
Tool handlers — one per job type.

Each handler knows four things about its tool: how to validate its config, how to
resolve its targets, how to execute it, and how to upload the result. The uniform
job lifecycle (availability check → claim → events → done/fail) lives in
``commands/jobs.py`` and drives these handlers, so every tool gets identical
claim/event/failure handling and the executor stays small.

Adding a tool is a one-file change: write a handler and register it below.
"""

import codecs
import copy
import hashlib
import json
import logging
import os
from collections.abc import Iterator
from itertools import chain
from pathlib import Path
from typing import Any, Generic, TypeVar

from vardrrunner import api, configs, keychain, manifests, redaction, resources, runner
from vardrrunner import config as runner_config
from vardrrunner.targets import _is_wildcard, _resolve_targets


def _extract_jsonl_field(output: Path, *fields: str) -> list[str]:
    """Read a JSONL file and return the first non-empty value from the given fields.

    Skips blank lines and lines that aren't valid JSON. Returns [] on OSError.
    Accepts multiple field names; the first non-empty value wins (e.g. "url" then "host").
    """
    targets: list[str] = []
    try:
        for obj in runner.iter_jsonl_objects(output):
            for field in fields:
                val = obj.get(field)
                if val:
                    targets.append(val)
                    break
    except OSError as e:
        logging.warning(
            "Failed to read tool output %s: %s",
            redaction.redact_text(str(output)),
            redaction.redact_exception(e),
        )
    return targets


def _write_host_import_jsonl(hosts: list[str], source: str, path: Path) -> None:
    """Write a list of hostnames to a JSONL file in httpx-import format."""
    with path.open("w") as fh:
        for host in hosts:
            fh.write(json.dumps({"host": host, "source": source}) + "\n")


def _read_jsonl_objects(path: Path) -> Iterator[dict[str, Any]]:
    try:
        yield from runner.iter_jsonl_objects(path, strict=True)
    except OSError as exc:
        raise runner.ToolError("Tool left no readable JSONL report; outcome unknown") from exc


def _write_jsonl(records: list[dict[str, Any]], path: Path) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for record in records:
            fh.write(json.dumps(record) + "\n")


def _wildcard_domains(client: api.VardrMapClient, engagement_id: str) -> list[str]:
    """Base domains of the engagement's wildcard scope entries (*.example.com → example.com)."""
    raw = client.scope(engagement_id)
    domains = []
    for item in raw.get("in", []):
        val = item.get("value", "")
        if _is_wildcard(val):
            stripped = val.lstrip("*").lstrip(".")
            if stripped:
                domains.append(stripped)
    return domains


# VardrMap refuses imports over 2 MiB by default (MAX_UPLOAD_BYTES). Large crawl and
# archive results are sent in pieces under that, leaving room for multipart overhead.
# The backend de-duplicates URL recon per engagement and source, within and across
# uploads, so splitting a result changes nothing about what ends up stored.
UPLOAD_CHUNK_BYTES = 1_500_000


def _validate_tool_jsonl(path: Path, tool: str = "") -> None:
    """Reject a broken tool report before any upload can mark the job done."""
    for obj in _read_jsonl_objects(path):
        if tool == "httpx" and not any(
            isinstance(obj.get(key), str) and obj[key] for key in ("url", "host")
        ):
            raise runner.ToolError("httpx report has no usable target; outcome unknown")
        if tool == "nuclei" and not (
            any(isinstance(obj.get(key), str) and obj[key] for key in ("template-id", "templateID"))
            and any(isinstance(obj.get(key), str) and obj[key] for key in ("matched-at", "host"))
        ):
            raise runner.ToolError("nuclei report has no usable finding target; outcome unknown")


def _upload_jsonl_in_chunks(
    client: api.VardrMapClient,
    engagement_id: str,
    tool: str,
    output: Path,
    max_bytes: int | None = None,
    job_id: str = "",
) -> int:
    """Upload a JSONL file in line-aligned pieces of at most ``max_bytes``; return the total.

    ``max_bytes`` defaults to ``UPLOAD_CHUNK_BYTES``, read at call time. A file that
    already fits is uploaded as-is. Piece files are always removed.
    """
    max_bytes = max_bytes or UPLOAD_CHUNK_BYTES

    def _count(result: dict) -> int:
        count = result.get("import_record", {}).get("imported_count", 0)
        return count if isinstance(count, int) else 0

    _validate_tool_jsonl(output)
    if resources.enforce_artifact(output, resources.report_byte_limit()) <= max_bytes:
        return _count(
            client.import_file(
                engagement_id, tool, str(output), **({"job_id": job_id} if job_id else {})
            )
        )

    total = 0
    pieces: list[Path] = []
    try:
        chunk: list[bytes] = []
        size = 0
        lines = (line for line in resources.report_lines(output) if line.strip())
        for line in chain(lines, (b"",)):
            if line and not line.endswith(b"\n"):
                line += b"\n"
            if len(line) > max_bytes:
                raise resources.ResourceLimitError("report line exceeds upload chunk size")
            if chunk and (not line or size + len(line) > max_bytes):
                piece = output.with_name(f"{output.stem}.part{len(pieces) + 1}.jsonl")
                pieces.append(piece)
                piece.write_bytes(b"".join(chunk))
                chunk, size = [], 0
            if line:
                chunk.append(line)
                size += len(line)
        for piece in pieces:
            total += _count(
                client.import_file(
                    engagement_id, tool, str(piece), **({"job_id": job_id} if job_id else {})
                )
            )
    finally:
        for piece in pieces:
            piece.unlink(missing_ok=True)
    return total


def _katana_record(obj: dict[str, Any]) -> dict[str, Any] | None:
    """Reduce one katana result to the fields VardrMap imports.

    katana writes the full raw request and response, bodies included, on every
    line. Uploading that would be large and would carry page content the operator
    never asked to store, so only the endpoint and response metadata are kept.
    """
    raw_request, raw_response = obj.get("request"), obj.get("response")
    request: dict[str, Any] = raw_request if isinstance(raw_request, dict) else {}
    response: dict[str, Any] = raw_response if isinstance(raw_response, dict) else {}
    url = request.get("endpoint")
    if not isinstance(url, str) or not url:
        return None
    raw_headers = response.get("headers")
    headers: dict[str, Any] = raw_headers if isinstance(raw_headers, dict) else {}
    content_type = next(
        (v for k, v in headers.items() if isinstance(k, str) and k.lower() == "content-type"), None
    )
    status = response.get("status_code")
    length = response.get("content_length")
    return {
        "url": url,
        "method": str(request.get("method") or "GET"),
        "status_code": status if isinstance(status, int) else None,
        "content_length": length if isinstance(length, int) else None,
        "content_type": content_type if isinstance(content_type, str) else None,
        "source": "katana",
    }


C = TypeVar("C")


class ToolHandler(Generic[C]):
    """Base class for a tool handler. ``tool`` is the executable name on PATH."""

    tool: str = ""

    def parse_config(self, cfg: dict) -> C:
        raise NotImplementedError

    def resolve_targets(
        self, client: api.VardrMapClient, engagement_id: str, target_source: str, config: C
    ) -> list[str]:
        raise NotImplementedError

    def running_label(self, targets: list[str], config: C) -> str:
        return f"{self.tool} against {len(targets)} target(s)"

    def execute(self, targets: list[str], run_dir: Path, config: C) -> Path | None:
        """Run the tool. Return the artifact to upload, or None if nothing was produced."""
        raise NotImplementedError

    def upload(
        self, client: api.VardrMapClient, engagement_id: str, output: Path, job_id: str = ""
    ) -> str:
        """Push the artifact to the backend. Return a one-line human summary."""
        raise NotImplementedError

    def extract_handoff_targets(self, output: Path) -> list[str]:
        """Extract targets from this stage's output to pass to the next pipeline stage.

        Returns [] for terminal stages (nuclei, nmap, naabu) or unparseable output.
        A non-empty return causes the pipeline to write a local handoff file so the
        next stage reads from it instead of the shared backend recon store.
        """
        return []

    def completion_error(self, output: Path) -> str | None:
        """A completed artifact may retain diagnostics for a failed prerequisite."""
        return None

    def normalize_handoff_targets(self, targets: list[str]) -> list[str]:
        """Normalize targets read from a handoff file before passing to execute().

        Default is identity. Override for tools that need bare host/IP input (nmap,
        dnsx, naabu) to strip URL scheme/path the way their resolve_targets() does.
        """
        return targets


def _resolve_standard(
    client: api.VardrMapClient, engagement_id: str, target_source: str, config: Any
) -> list[str]:
    """Scope/recon target resolution shared by httpx, nuclei, and nmap."""
    return _resolve_targets(
        client,
        engagement_id,
        scope=(target_source == "scope"),
        from_recon=(target_source == "recon"),
        target=None,
        targets_file=None,
        status_code=getattr(config, "status_code", None),
        limit=config.limit,
        apply_local_policy=False,
    )


class HttpxHandler(ToolHandler[configs.HttpxConfig]):
    tool = "httpx"

    def parse_config(self, cfg: dict) -> configs.HttpxConfig:
        return configs.HttpxConfig.from_dict(cfg)

    def resolve_targets(
        self,
        client: api.VardrMapClient,
        engagement_id: str,
        target_source: str,
        config: configs.HttpxConfig,
    ) -> list[str]:
        return _resolve_standard(client, engagement_id, target_source, config)

    def execute(
        self, targets: list[str], run_dir: Path, config: configs.HttpxConfig
    ) -> Path | None:
        output = run_dir / "httpx.jsonl"
        runner.run_httpx(
            targets, output, timeout=config.timeout, rate=config.rate, headers=config.headers
        )
        return output

    def upload(
        self, client: api.VardrMapClient, engagement_id: str, output: Path, job_id: str = ""
    ) -> str:
        _validate_tool_jsonl(output, "httpx")
        result = client.import_file(
            engagement_id, "httpx", str(output), **({"job_id": job_id} if job_id else {})
        )
        count = result.get("import_record", {}).get("imported_count", "?")
        return f"imported {count} result(s)"

    def extract_handoff_targets(self, output: Path) -> list[str]:
        return _extract_jsonl_field(output, "url", "host")


class NucleiHandler(ToolHandler[configs.NucleiConfig]):
    tool = "nuclei"

    def parse_config(self, cfg: dict) -> configs.NucleiConfig:
        return configs.NucleiConfig.from_dict(cfg)

    def resolve_targets(
        self,
        client: api.VardrMapClient,
        engagement_id: str,
        target_source: str,
        config: configs.NucleiConfig,
    ) -> list[str]:
        return _resolve_standard(client, engagement_id, target_source, config)

    def running_label(self, targets: list[str], config: configs.NucleiConfig) -> str:
        label = f"severity={config.severity}" if config.severity else "all"
        return f"nuclei ({label}) against {len(targets)} target(s)"

    def execute(
        self, targets: list[str], run_dir: Path, config: configs.NucleiConfig
    ) -> Path | None:
        output = run_dir / "nuclei.jsonl"
        runner.run_nuclei(
            targets,
            output,
            severity=config.severity,
            templates=config.templates,
            timeout=config.timeout,
            rate=config.rate,
            headers=config.headers,
        )
        return output

    def upload(
        self, client: api.VardrMapClient, engagement_id: str, output: Path, job_id: str = ""
    ) -> str:
        _validate_tool_jsonl(output, "nuclei")
        result = client.import_file(
            engagement_id, "nuclei", str(output), **({"job_id": job_id} if job_id else {})
        )
        count = result.get("import_record", {}).get("imported_count", "?")
        return f"imported {count} finding(s)"


class NmapHandler(ToolHandler[configs.NmapConfig]):
    tool = "nmap"

    def parse_config(self, cfg: dict) -> configs.NmapConfig:
        return configs.NmapConfig.from_dict(cfg)

    def resolve_targets(
        self,
        client: api.VardrMapClient,
        engagement_id: str,
        target_source: str,
        config: configs.NmapConfig,
    ) -> list[str]:
        raw = _resolve_standard(client, engagement_id, target_source, config)
        # nmap needs bare hosts, not full URLs; normalize and de-duplicate.
        return list(dict.fromkeys(runner.strip_url_to_host(t) for t in raw if t.strip()))

    def running_label(self, targets: list[str], config: configs.NmapConfig) -> str:
        return f"nmap --top-ports {config.top_ports} against {len(targets)} target(s)"

    def normalize_handoff_targets(self, targets: list[str]) -> list[str]:
        return list(dict.fromkeys(runner.strip_url_to_host(t) for t in targets if t.strip()))

    def execute(self, targets: list[str], run_dir: Path, config: configs.NmapConfig) -> Path | None:
        xml_path = run_dir / "nmap.xml"
        runner.run_nmap(
            targets,
            xml_path,
            top_ports=config.top_ports,
            timing=config.timing,
            timeout=config.timeout,
        )
        return xml_path

    def upload(
        self, client: api.VardrMapClient, engagement_id: str, output: Path, job_id: str = ""
    ) -> str:
        services = runner.parse_nmap_xml(output)
        if not services:
            return "no open ports found"
        result = client.create_services(
            engagement_id, services, **({"job_id": job_id} if job_id else {})
        )
        created = result.get("created", 0)
        updated = result.get("updated", 0)
        return f"{created} new, {updated} updated service(s)"


class SubfinderHandler(ToolHandler[configs.SubfinderConfig]):
    tool = "subfinder"

    def parse_config(self, cfg: dict) -> configs.SubfinderConfig:
        return configs.SubfinderConfig.from_dict(cfg)

    def resolve_targets(
        self,
        client: api.VardrMapClient,
        engagement_id: str,
        target_source: str,
        config: configs.SubfinderConfig,
    ) -> list[str]:
        # subfinder enumerates wildcard scope entries (*.example.com → example.com),
        # regardless of target_source.
        return _wildcard_domains(client, engagement_id)

    def running_label(self, targets: list[str], config: configs.SubfinderConfig) -> str:
        return f"subfinder on {len(targets)} domain(s)"

    def execute(
        self, targets: list[str], run_dir: Path, config: configs.SubfinderConfig
    ) -> Path | None:
        sf_output = run_dir / "subfinder.txt"

        runner.run_subfinder(targets, sf_output, timeout=config.timeout)
        if not sf_output.exists() or sf_output.stat().st_size == 0:
            return None
        hosts = [
            line.decode().strip() for line in resources.report_lines(sf_output) if line.strip()
        ]
        if not hosts:
            return None
        # Convert discovered hosts into httpx-compatible JSONL for the import endpoint.
        jsonl_path = run_dir / "subfinder_httpx.jsonl"
        _write_host_import_jsonl(hosts, "subfinder", jsonl_path)
        return jsonl_path

    def upload(
        self, client: api.VardrMapClient, engagement_id: str, output: Path, job_id: str = ""
    ) -> str:
        result = client.import_file(
            engagement_id, "httpx", str(output), **({"job_id": job_id} if job_id else {})
        )
        count = result.get("import_record", {}).get("imported_count", "?")
        return f"imported {count} subdomain(s) as recon targets"

    def extract_handoff_targets(self, output: Path) -> list[str]:
        return _extract_jsonl_field(output, "host")


class DnsxHandler(ToolHandler[configs.DnsxConfig]):
    tool = "dnsx"

    def parse_config(self, cfg: dict) -> configs.DnsxConfig:
        return configs.DnsxConfig.from_dict(cfg)

    def resolve_targets(
        self,
        client: api.VardrMapClient,
        engagement_id: str,
        target_source: str,
        config: configs.DnsxConfig,
    ) -> list[str]:
        raw = _resolve_standard(client, engagement_id, target_source, config)
        # dnsx resolves bare hostnames, not URLs.
        return list(dict.fromkeys(runner.strip_url_to_host(t) for t in raw if t.strip()))

    def running_label(self, targets: list[str], config: configs.DnsxConfig) -> str:
        return f"dnsx on {len(targets)} host(s)"

    def normalize_handoff_targets(self, targets: list[str]) -> list[str]:
        return list(dict.fromkeys(runner.strip_url_to_host(t) for t in targets if t.strip()))

    def execute(self, targets: list[str], run_dir: Path, config: configs.DnsxConfig) -> Path | None:
        out = run_dir / "dnsx.txt"
        runner.run_dnsx(targets, out, timeout=config.timeout)
        if not out.exists() or out.stat().st_size == 0:
            return None
        hosts = [line.decode().strip() for line in resources.report_lines(out) if line.strip()]
        if not hosts:
            return None
        # Resolvable hosts become recon targets (httpx-compatible JSONL).
        jsonl_path = run_dir / "dnsx_httpx.jsonl"
        _write_host_import_jsonl(hosts, "dnsx", jsonl_path)
        return jsonl_path

    def upload(
        self, client: api.VardrMapClient, engagement_id: str, output: Path, job_id: str = ""
    ) -> str:
        result = client.import_file(
            engagement_id, "httpx", str(output), **({"job_id": job_id} if job_id else {})
        )
        count = result.get("import_record", {}).get("imported_count", "?")
        return f"imported {count} resolvable host(s)"

    def extract_handoff_targets(self, output: Path) -> list[str]:
        return _extract_jsonl_field(output, "host")


class NaabuHandler(ToolHandler[configs.NaabuConfig]):
    tool = "naabu"

    def parse_config(self, cfg: dict) -> configs.NaabuConfig:
        return configs.NaabuConfig.from_dict(cfg)

    def resolve_targets(
        self,
        client: api.VardrMapClient,
        engagement_id: str,
        target_source: str,
        config: configs.NaabuConfig,
    ) -> list[str]:
        raw = _resolve_standard(client, engagement_id, target_source, config)
        return list(dict.fromkeys(runner.strip_url_to_host(t) for t in raw if t.strip()))

    def running_label(self, targets: list[str], config: configs.NaabuConfig) -> str:
        return f"naabu --top-ports {config.top_ports} on {len(targets)} host(s)"

    def normalize_handoff_targets(self, targets: list[str]) -> list[str]:
        return list(dict.fromkeys(runner.strip_url_to_host(t) for t in targets if t.strip()))

    def execute(
        self, targets: list[str], run_dir: Path, config: configs.NaabuConfig
    ) -> Path | None:
        out = run_dir / "naabu.json"
        runner.run_naabu(targets, out, top_ports=config.top_ports, timeout=config.timeout)
        return out

    def upload(
        self, client: api.VardrMapClient, engagement_id: str, output: Path, job_id: str = ""
    ) -> str:
        services = runner.parse_naabu_json(output)
        if not services:
            return "no open ports found"
        result = client.create_services(
            engagement_id, services, **({"job_id": job_id} if job_id else {})
        )
        created = result.get("created", 0)
        updated = result.get("updated", 0)
        return f"{created} new, {updated} updated service(s)"


_REFERENCE_SOURCES = (("value_env", "env"), ("value_keychain", "keychain"))


def _case_origins(test_case: dict) -> list[str]:
    """Every origin a case sends requests to: the request, setup steps, identity
    preflights and the write verifier (with its reset). Raises ConfigError for a
    missing or non-http(s) URL, so an approval check can never pass vacuously."""
    request = test_case.get("request")
    urls = [request.get("url") if isinstance(request, dict) else None]
    for step in test_case.get("setup") or []:
        if isinstance(step, dict) and isinstance(step.get("request"), dict):
            urls.append(step["request"].get("url"))
    for identity in configs.gate_identities(test_case):
        preflight = identity.get("preflight")
        if isinstance(preflight, dict):
            urls.append(preflight.get("url"))
    verification = test_case.get("write_verification")
    if isinstance(verification, dict):
        for holder in (verification, verification.get("reset")):
            if isinstance(holder, dict) and isinstance(holder.get("request"), dict):
                urls.append(holder["request"].get("url"))
    origins: list[str] = []
    for url in urls:
        try:
            origin = runner_config.url_origin(str(url or ""))
        except runner_config.InvalidApproval as e:
            raise configs.ConfigError(f"test case target: {e}") from e
        if origin not in origins:
            origins.append(origin)
    return origins


def _refuse_environment_references(value: Any) -> None:
    """VardrGate expands ${VAR}; a backend case must not carry one (ADR 0023)."""
    if isinstance(value, str):
        if "${" in value:
            raise configs.ConfigError(
                "test case contains a ${...} environment reference; credentials must use "
                "value_env or value_keychain"
            )
    elif isinstance(value, dict):
        for key, item in value.items():
            _refuse_environment_references(str(key))
            _refuse_environment_references(item)
    elif isinstance(value, list):
        for item in value:
            _refuse_environment_references(item)


def credential_references(test_case: dict) -> list[tuple[str, str, str]]:
    """(identity id, source, name) for every reference in a case. Names only."""
    refs: list[tuple[str, str, str]] = []
    for idx, identity in enumerate(configs.gate_identities(test_case)):
        cred = identity.get("credential")
        if not isinstance(cred, dict):
            continue
        for key, source in _REFERENCE_SOURCES:
            if cred.get(key):
                refs.append((str(identity.get("id", f"#{idx}")), source, str(cred[key])))
    return refs


def check_gate_case(test_case: dict, engagement_id: str) -> None:
    """Refuse a backend Gate case this runner must not execute (ADR 0023).

    A case may not carry ${...} references, and every value_env / value_keychain
    reference must be approved by the operator for this engagement and for every
    origin the case contacts (``vardrrunner credentials approve``). Raises
    ``ConfigError`` naming the first unapproved reference; resolves nothing.
    """
    _refuse_environment_references(test_case)
    from vardrrunner import credential_grants

    grant_policy = credential_grants.current()
    if grant_policy is not None:
        for identity in configs.gate_identities(test_case):
            cred = identity.get("credential")
            if cred is None:
                continue
            if not isinstance(cred, dict):
                raise credential_grants.GrantError("malformed_grant_reference")
            if cred.get("value"):
                raise credential_grants.GrantError(
                    "literal_credentials_unsupported_for_expiring_grants"
                )
            supplied = [key for key, _ in _REFERENCE_SOURCES if key in cred]
            if len(supplied) > 1:
                raise credential_grants.GrantError("malformed_grant_reference")
            for key in supplied:
                if type(cred[key]) is not str or not cred[key] or cred[key] != cred[key].strip():
                    raise credential_grants.GrantError("malformed_grant_reference")
        try:
            origins = _case_origins(test_case)
        except configs.ConfigError:
            raise credential_grants.GrantError("invalid_grant_target") from None
        grant_policy.check(engagement_id, origins, credential_references(test_case))
        return
    refs = credential_references(test_case)
    if not refs:
        return
    origins = _case_origins(test_case)
    for identity_id, source, name in refs:
        for origin in origins:
            if not runner_config.credential_approved(engagement_id, origin, source, name):
                raise configs.ConfigError(
                    f"identity {identity_id!r}: {source} reference {name!r} is not approved "
                    f"for engagement {engagement_id or '(none)'} at {origin}; run "
                    f"`vardrrunner credentials approve --engagement {engagement_id or '<id>'} "
                    f"--origin {origin} --{source} {name}`"
                )


def _resolve_identity_secrets(test_case: dict, engagement_id: str) -> dict:
    """Return a copy of ``test_case`` with each identity credential's value
    resolved from a local source, so real secrets never travel through — or
    persist in — the backend.

    A credential may specify at most one of:
      - ``value`` — a literal (used as-is; convenient for local runs)
      - ``value_env`` — an environment variable name, read on this machine
      - ``value_keychain`` — an account looked up in the OS keychain

    A reference is resolved only after ``check_gate_case`` finds it approved for
    ``engagement_id``. A referenced-but-missing secret raises ``ConfigError`` so
    the job fails instead of silently running with a blank credential.
    """
    check_gate_case(test_case, engagement_id)
    resolved = copy.deepcopy(test_case)
    from vardrrunner import credential_grants

    try:
        for idx, identity in enumerate(configs.gate_identities(resolved)):
            cred = identity.get("credential")
            if isinstance(cred, dict):
                _resolve_one_credential(cred, str(identity.get("id", f"#{idx}")))
    except Exception:
        if credential_grants.current() is not None:
            raise credential_grants.GrantError("credential_resolution_failed") from None
        raise
    if credential_grants.current() is not None:
        check_gate_case(test_case, engagement_id)
    return resolved


def _resolve_one_credential(cred: dict, identity_id: str) -> None:
    provided = [k for k in ("value", "value_env", "value_keychain") if cred.get(k)]
    if len(provided) > 1:
        raise configs.ConfigError(
            f"identity {identity_id!r}: credential must specify only one of "
            "value, value_env, value_keychain"
        )
    env_name = cred.pop("value_env", None)
    kc_account = cred.pop("value_keychain", None)
    if env_name:
        value = os.environ.get(str(env_name))
        if not value:
            raise configs.ConfigError(
                f"identity {identity_id!r}: environment variable {env_name!r} is not set"
            )
        cred["value"] = value
    elif kc_account:
        value = keychain.get_secret(str(kc_account))
        if not value:
            raise configs.ConfigError(
                f"identity {identity_id!r}: no keychain secret for account {kc_account!r}"
            )
        cred["value"] = value
    # Otherwise: a literal value or an anonymous credential — left untouched.


class KatanaHandler(ToolHandler[configs.KatanaConfig]):
    tool = "katana"

    def parse_config(self, cfg: dict) -> configs.KatanaConfig:
        return configs.KatanaConfig.from_dict(cfg)

    def resolve_targets(
        self,
        client: api.VardrMapClient,
        engagement_id: str,
        target_source: str,
        config: configs.KatanaConfig,
    ) -> list[str]:
        return _resolve_standard(client, engagement_id, target_source, config)

    def running_label(self, targets: list[str], config: configs.KatanaConfig) -> str:
        js = ", JavaScript parsing" if config.js_crawl else ""
        return f"katana crawl (depth {config.depth}{js}) of {len(targets)} target(s)"

    def execute(
        self, targets: list[str], run_dir: Path, config: configs.KatanaConfig
    ) -> Path | None:
        raw_output = run_dir / "katana.jsonl"
        runner.run_katana(
            targets,
            raw_output,
            depth=config.depth,
            js_crawl=config.js_crawl,
            timeout=config.timeout,
            rate=config.rate,
            headers=config.headers,
        )
        seen: set[tuple[str, str]] = set()
        records = []
        objects = 0
        for obj in _read_jsonl_objects(raw_output):
            objects += 1
            record = _katana_record(obj)
            if record is None:
                continue
            key = (record["method"], record["url"])
            if key not in seen:
                seen.add(key)
                records.append(record)
        if not records:
            if objects:
                raise runner.ToolError("katana report has no usable endpoints; outcome unknown")
            return None
        import_path = run_dir / "katana_import.jsonl"
        _write_jsonl(records, import_path)
        return import_path

    def upload(
        self, client: api.VardrMapClient, engagement_id: str, output: Path, job_id: str = ""
    ) -> str:
        count = _upload_jsonl_in_chunks(client, engagement_id, "katana", output, job_id=job_id)
        return f"imported {count} endpoint(s)"

    def extract_handoff_targets(self, output: Path) -> list[str]:
        return list(dict.fromkeys(_extract_jsonl_field(output, "url")))


class GauHandler(ToolHandler[configs.GauConfig]):
    tool = "gau"

    def parse_config(self, cfg: dict) -> configs.GauConfig:
        return configs.GauConfig.from_dict(cfg)

    def resolve_targets(
        self,
        client: api.VardrMapClient,
        engagement_id: str,
        target_source: str,
        config: configs.GauConfig,
    ) -> list[str]:
        # Like subfinder, gau works on domains: the wildcard scope entries.
        return _wildcard_domains(client, engagement_id)

    def running_label(self, targets: list[str], config: configs.GauConfig) -> str:
        providers = ", ".join(config.providers) if config.providers else "all providers"
        return f"gau archive lookup ({providers}) for {len(targets)} domain(s)"

    def execute(self, targets: list[str], run_dir: Path, config: configs.GauConfig) -> Path | None:
        raw_output = run_dir / "gau.jsonl"
        runner.run_gau(
            targets,
            raw_output,
            subs=config.subs,
            providers=config.providers,
            timeout=config.timeout,
        )
        urls = []
        objects = 0
        for obj in _read_jsonl_objects(raw_output):
            objects += 1
            url = obj.get("url")
            if isinstance(url, str) and url:
                urls.append(url)
        urls = list(dict.fromkeys(urls))
        if not urls:
            if objects:
                raise runner.ToolError("gau report has no usable URLs; outcome unknown")
            return None
        import_path = run_dir / "gau_import.jsonl"
        _write_jsonl([{"url": url, "source": "gau"} for url in urls], import_path)
        return import_path

    def upload(
        self, client: api.VardrMapClient, engagement_id: str, output: Path, job_id: str = ""
    ) -> str:
        count = _upload_jsonl_in_chunks(client, engagement_id, "gau", output, job_id=job_id)
        return f"imported {count} URL(s)"

    def extract_handoff_targets(self, output: Path) -> list[str]:
        return _extract_jsonl_field(output, "url")


class _ReportShapeError(ValueError):
    """A valid JSON report lacks the tool's required result array."""


class _JSONCursor:
    """Decode one JSON value at a time from a bounded binary report stream."""

    def __init__(self, stream):
        self.stream = stream
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
        self.json_decoder = runner.strict_json_decoder()
        self.buffer = ""
        self.position = 0
        self.eof = False
        self.nesting = 0
        self.in_string = False
        self.escaped = False

    def _fill(self) -> None:
        chunk = self.stream.read(64 * 1024)
        self.buffer = self.buffer[self.position :]
        self.position = 0
        decoded = self.decoder.decode(chunk, final=not chunk)
        for char in decoded:
            if self.in_string:
                if self.escaped:
                    self.escaped = False
                elif char == "\\":
                    self.escaped = True
                elif char == '"':
                    self.in_string = False
            elif char == '"':
                self.in_string = True
            elif char in "[{":
                self.nesting += 1
                if self.nesting > resources.MAX_JSON_DEPTH:
                    raise resources.ResourceLimitError("JSON report exceeds local nesting limit")
            elif char in "]}":
                self.nesting -= 1
        self.buffer += decoded
        self.eof = not chunk

    def peek(self) -> str:
        while True:
            while self.position < len(self.buffer) and self.buffer[self.position] in " \t\r\n":
                self.position += 1
            if self.position < len(self.buffer):
                return self.buffer[self.position]
            if self.eof:
                return ""
            self._fill()

    def consume(self, expected: str) -> None:
        if self.peek() != expected:
            raise ValueError(f"Expected JSON '{expected}'")
        self.position += 1

    def value(self) -> Any:
        self.peek()
        while True:
            # One read may include a small lookahead beyond the current value.
            if len(self.buffer) - self.position > resources.MAX_JSON_VALUE_CHARS + 64 * 1024:
                raise resources.ResourceLimitError("JSON report value exceeds local size limit")
            try:
                value, end = self.json_decoder.raw_decode(self.buffer, self.position)
            except json.JSONDecodeError:
                if len(self.buffer) - self.position > resources.MAX_JSON_VALUE_CHARS:
                    raise resources.ResourceLimitError(
                        "JSON report value exceeds local size limit"
                    ) from None
                if self.eof:
                    raise
                self._fill()
                continue
            if end - self.position > resources.MAX_JSON_VALUE_CHARS:
                raise resources.ResourceLimitError("JSON report value exceeds local size limit")
            if (
                type(value) in (int, float)
                and not self.eof
                and self.buffer[end:] in (".", "e", "E", "e+", "e-", "E+", "E-")
            ):
                self._fill()
                continue
            # A number or literal at the end of a chunk may continue in the next.
            if end == len(self.buffer) and not self.eof:
                self._fill()
                continue
            self.position = end
            return value

    def skip_value(self) -> None:
        """Validate and discard a compound value without materializing it."""
        opening = self.peek()
        if opening not in ("[", "{"):
            self.value()
            return
        closing = "]" if opening == "[" else "}"
        self.consume(opening)
        if self.peek() == closing:
            self.consume(closing)
            return
        while True:
            if opening == "{":
                if not isinstance(self.value(), str):
                    raise ValueError("JSON object key must be a string")
                self.consume(":")
            self.skip_value()
            if self.peek() != ",":
                break
            self.consume(",")
        self.consume(closing)


def _report_array_items(output: Path, key: str) -> Iterator[Any]:
    """Parse one top-level JSON array without retaining the rest of the report."""
    found = False
    count = 0
    with resources.report_stream(output) as stream:
        cursor = _JSONCursor(stream)
        cursor.consume("{")
        if cursor.peek() != "}":
            while True:
                member = cursor.value()
                if not isinstance(member, str):
                    raise ValueError("JSON object key must be a string")
                cursor.consume(":")
                if member == key:
                    if found or cursor.peek() != "[":
                        raise _ReportShapeError(f"missing or duplicate '{key}' array")
                    found = True
                    cursor.consume("[")
                    if cursor.peek() != "]":
                        while True:
                            count += 1
                            if count > resources.MAX_REPORT_LINES:
                                raise resources.ResourceLimitError(
                                    f"{key} report exceeds local record count limit"
                                )
                            yield cursor.value()
                            if cursor.peek() != ",":
                                break
                            cursor.consume(",")
                    cursor.consume("]")
                else:
                    cursor.skip_value()
                if cursor.peek() != ",":
                    break
                cursor.consume(",")
        cursor.consume("}")
        if cursor.peek():
            raise ValueError("Trailing content after JSON report")
    if not found:
        raise _ReportShapeError(f"missing '{key}' array")


def _ffuf_records(output: Path) -> Iterator[dict[str, Any]]:
    """Reduce one ffuf JSON report to the records VardrMap's ffuf importer reads.

    The keys are deliberately ffuf's own (``input.FUZZ``, ``status``,
    ``content-type``) rather than a compact shape of our own: VardrMap's
    ``parse_ffuf`` already reads exactly these, so a run imports with no
    backend parser change.

    **An unreadable report is a failure, not an empty result.** A valid report
    whose ``results`` array is empty means ffuf found no matches; a report that
    is absent, unreadable or not the shape ffuf writes means the outcome is
    *unknown*. Returning ``[]`` for both would let a broken run finish as a
    green job that silently claims this host has nothing on it — the same
    mistake as skipping a target, and worse, because it is recorded as coverage.

    A single malformed *entry* inside an otherwise valid results array is
    skipped rather than fatal: the report parsed, so the run is accounted for,
    and one bad row should not discard the rest of a long scan. An array with
    advertised entries but no usable URL is an unknown outcome, not clean.
    """
    advertised = 0
    usable = 0
    try:
        for item in _report_array_items(output, "results"):
            advertised += 1
            if not isinstance(item, dict):
                continue
            url = item.get("url")
            if not isinstance(url, str) or not url:
                continue
            usable += 1
            raw_input = item.get("input")
            word = raw_input.get("FUZZ") if isinstance(raw_input, dict) else None
            yield {
                "url": url,
                "input": {"FUZZ": str(word) if word else ""},
                "status": item.get("status"),
                "length": item.get("length"),
                "words": item.get("words"),
                "lines": item.get("lines"),
                "content-type": item.get("content-type") or "",
            }
        if advertised and not usable:
            raise runner.ToolError("ffuf report has no usable result entries; outcome unknown")
    except OSError as exc:
        raise runner.ToolError(
            f"ffuf left no readable report at {output.name}: {exc.__class__.__name__}. "
            "The run's outcome is unknown, so the job fails rather than report no matches."
        ) from exc
    except _ReportShapeError as exc:
        raise runner.ToolError(
            f"ffuf's report at {output.name} has no usable 'results' array, so the run's "
            "outcome is unknown. The job fails rather than report no matches."
        ) from exc
    except ValueError as exc:
        raise runner.ToolError(
            f"ffuf's report at {output.name} is not valid JSON, so the run's outcome is "
            "unknown. The job fails rather than report no matches."
        ) from exc


class FfufHandler(ToolHandler[configs.FfufConfig]):
    """Content discovery with ffuf, one site root at a time.

    Unlike the other handlers this runs the tool once per target (see
    ``runner.run_ffuf`` for why), merging every report into one upload. A
    non-zero exit on any target fails the job, and so does a report that cannot
    be read (see ``_ffuf_records``): quietly treating either as "nothing found"
    would report coverage the engagement does not actually have.
    """

    tool = "ffuf"

    def parse_config(self, cfg: dict) -> configs.FfufConfig:
        return configs.FfufConfig.from_dict(cfg)

    def resolve_targets(
        self,
        client: api.VardrMapClient,
        engagement_id: str,
        target_source: str,
        config: configs.FfufConfig,
    ) -> list[str]:
        raw = _resolve_standard(client, engagement_id, target_source, config)
        return self.normalize_handoff_targets(raw)

    def normalize_handoff_targets(self, targets: list[str]) -> list[str]:
        # Many recon URLs share one root; fuzzing it twice would double the load.
        bases = (runner.base_url(t) for t in targets)
        return list(dict.fromkeys(b for b in bases if b))

    def running_label(self, targets: list[str], config: configs.FfufConfig) -> str:
        extras = f" +{','.join(config.extensions)}" if config.extensions else ""
        return (
            f"ffuf content discovery ({config.wordlist}{extras}, {config.rate} req/s) "
            f"over {len(targets)} site root(s)"
        )

    def execute(self, targets: list[str], run_dir: Path, config: configs.FfufConfig) -> Path | None:
        wordlist = runner.resolve_wordlist(config.wordlist)
        seen: set[str] = set()
        merged_bytes = 0
        maximum = resources.report_byte_limit()
        import_path = run_dir / "ffuf_import.jsonl"
        try:
            with import_path.open("w", encoding="utf-8", newline="\n") as merged:
                for index, target in enumerate(targets, start=1):
                    # ffuf exits 0 with a valid empty report for an unreachable host.
                    # Probe once before fuzzing so this cannot masquerade as coverage.
                    unreachable = runner.probe_reachable(target)
                    if unreachable:
                        raise runner.ToolError(
                            f"ffuf target {target} is unreachable ({unreachable}). ffuf would "
                            "exit 0 with no results, which is indistinguishable from 'nothing "
                            "found', so the job fails rather than report an empty result for a "
                            "host that was never looked at."
                        )
                    report = run_dir / f"ffuf.{index}.json"
                    runner.run_ffuf(
                        target,
                        report,
                        wordlist,
                        extensions=config.extensions,
                        match_codes=config.match_codes,
                        rate=config.rate,
                        timeout=config.timeout,
                        headers=config.headers,
                    )
                    for record in _ffuf_records(report):
                        if record["url"] in seen:
                            continue
                        line = json.dumps(record) + "\n"
                        merged_bytes += len(line.encode("utf-8"))
                        if merged_bytes > maximum or len(seen) >= resources.MAX_REPORT_LINES:
                            raise resources.ResourceLimitError(
                                "merged ffuf report exceeds local limit"
                            )
                        seen.add(record["url"])
                        merged.write(line)
        except Exception:
            import_path.unlink(missing_ok=True)
            raise
        if not seen:
            import_path.unlink()
            return None
        return import_path

    def upload(
        self, client: api.VardrMapClient, engagement_id: str, output: Path, job_id: str = ""
    ) -> str:
        count = _upload_jsonl_in_chunks(client, engagement_id, "ffuf", output, job_id=job_id)
        return f"imported {count} path(s)"

    def extract_handoff_targets(self, output: Path) -> list[str]:
        return list(dict.fromkeys(_extract_jsonl_field(output, "url")))


class DalfoxHandler(ToolHandler[configs.DalfoxConfig]):
    """XSS scanning with dalfox, uploading candidates for a human to verify.

    The report is uploaded as dalfox wrote it, bar the one thing that must not
    travel: nothing here re-grades a match, renames a tier or decides what is
    confirmed. VardrMap's importer reads dalfox's own field names, and the
    verification signal (tier, detection method, confidence) is preserved end to
    end so the operator triages on what the scanner actually said.
    """

    tool = "dalfox"

    def parse_config(self, cfg: dict) -> configs.DalfoxConfig:
        return configs.DalfoxConfig.from_dict(cfg)

    def resolve_targets(
        self,
        client: api.VardrMapClient,
        engagement_id: str,
        target_source: str,
        config: configs.DalfoxConfig,
    ) -> list[str]:
        # dalfox needs URLs with parameters to fuzz, so recon URLs are the useful
        # source; scope entries work when they are concrete URLs.
        raw = _resolve_standard(client, engagement_id, target_source, config)
        return list(dict.fromkeys(t.strip() for t in raw if t.strip()))

    def running_label(self, targets: list[str], config: configs.DalfoxConfig) -> str:
        mining = "" if config.mining else ", no mining"
        return (
            f"dalfox XSS scan ({config.worker} workers/target, {config.delay}ms delay"
            f"{mining}) over {len(targets)} URL(s)"
        )

    def execute(
        self, targets: list[str], run_dir: Path, config: configs.DalfoxConfig
    ) -> Path | None:
        """Run dalfox and reconcile what the process said with what the report says.

        Four outcomes, and a report file existing decides none of them:

        - exit 0 + a readable report with no findings: a **valid empty result**.
        - exit 1 + a readable report with findings: **usable findings**.
        - exit 2 or any other code: an **execution failure** (``run_dalfox`` raises),
          whatever is on disk — a report left by a run that errored is not a result.
        - a report that is absent, unreadable or the wrong shape: **outcome unknown**,
          which is not the same as "no XSS found".

        The exit code and the report must also agree. Exit 1 with an empty report
        means dalfox claims to have found something that was never written down;
        exit 0 with findings means the report contradicts the process. Either way
        one of the two is wrong and there is no telling which, so the job fails
        rather than uploading a possibly-wrong answer or silently discarding it.
        """
        output = run_dir / "dalfox.json"
        code = runner.run_dalfox(
            targets,
            output,
            worker=config.worker,
            delay=config.delay,
            mining=config.mining,
            timeout=config.timeout,
            headers=config.headers,
        )
        findings = _read_dalfox_findings(output)
        if code == runner.DALFOX_EXIT_FINDINGS and not findings:
            raise runner.ToolError(
                "dalfox exited 1 (findings reported) but its report contains none, so what "
                "it found is unknown. The job fails rather than report a clean scan."
            )
        if code == runner.DALFOX_EXIT_CLEAN and findings:
            raise runner.ToolError(
                f"dalfox exited 0 (no findings) but its report contains {findings}. "
                "The process and the report disagree, so neither can be trusted; the job "
                "fails rather than upload or discard them."
            )
        if code not in runner.DALFOX_OK_EXIT_CODES:
            raise runner.ToolError(f"dalfox returned unexpected exit code {code!r}")
        return output

    def upload(
        self, client: api.VardrMapClient, engagement_id: str, output: Path, job_id: str = ""
    ) -> str:
        _read_dalfox_findings(output)
        result = client.import_file(
            engagement_id, "dalfox", str(output), **({"job_id": job_id} if job_id else {})
        )
        record = result.get("import_record", {})
        count = record.get("imported_count", "?")
        # The backend dedupes dalfox, so the interesting number is what is new.
        # Say "candidate" rather than "finding": nothing here has been verified.
        incomplete = _dalfox_incomplete(output)
        suffix = " (dalfox reported the scan incomplete)" if incomplete else ""
        return f"imported {count} new XSS candidate(s){suffix}"


def _read_dalfox_findings(output: Path) -> int:
    """Count finding objects in dalfox's report, or fail if it is unusable.

    "No findings" and "could not read the report" must never look alike: a valid
    ``{"findings": []}`` is a clean scan, while an absent file, unreadable file,
    non-JSON, or JSON without a ``findings`` array means the outcome is unknown.
    A file merely existing is not evidence of anything — it may be empty,
    truncated, or left behind by a run that failed.
    """
    try:
        advertised = 0
        usable = 0
        for item in _report_array_items(output, "findings"):
            advertised += 1
            usable += isinstance(item, dict)
        if advertised and not usable:
            raise runner.ToolError("dalfox report has no usable finding entries; outcome unknown")
        return usable
    except OSError as exc:
        raise runner.ToolError(
            f"dalfox left no readable report ({exc.__class__.__name__}), so the run's "
            "outcome is unknown. The job fails rather than report no findings."
        ) from exc
    except _ReportShapeError as exc:
        raise runner.ToolError(
            "dalfox's report has no usable 'findings' array, so the run's outcome is "
            "unknown. The job fails rather than report no findings."
        ) from exc
    except ValueError as exc:
        raise runner.ToolError(
            "dalfox's report is not valid JSON, so the run's outcome is unknown. The job "
            "fails rather than report no findings."
        ) from exc


def _dalfox_incomplete(output: Path) -> bool:
    """Whether dalfox flagged its own scan as incomplete, from the report's meta.

    Worth surfacing in the job summary: an incomplete scan that found nothing is
    not evidence that there is nothing to find, and the operator reading the job
    log is the person who needs to know that.
    """
    try:
        incomplete = False
        with resources.report_stream(output) as stream:
            cursor = _JSONCursor(stream)
            cursor.consume("{")
            if cursor.peek() != "}":
                while True:
                    member = cursor.value()
                    if not isinstance(member, str):
                        raise ValueError("JSON object key must be a string")
                    cursor.consume(":")
                    if member == "meta":
                        meta = cursor.value()
                        incomplete = (
                            bool(meta.get("incomplete")) if isinstance(meta, dict) else False
                        )
                    else:
                        cursor.skip_value()
                    if cursor.peek() != ",":
                        break
                    cursor.consume(",")
            cursor.consume("}")
            if cursor.peek():
                raise ValueError("Trailing content after JSON report")
        return incomplete
    except (OSError, ValueError):
        return False


class VardrGateHandler(ToolHandler[configs.VardrGateConfig]):
    """Run a VardrGate API authorization test job and upload its result.

    This handler differs from the recon handlers: the job is self-contained, so
    there are no scope/recon targets to resolve, and the result is attached to
    the job itself (``POST /jobs/{id}/upload``) rather than imported to an engagement.
    The runner never imports VardrGate internals — it shells out to the binary
    and uploads the sanitized JSON result.
    """

    tool = "vardrgate_api_test"

    def parse_config(self, cfg: dict) -> configs.VardrGateConfig:
        return configs.VardrGateConfig.from_dict(cfg)

    def resolve_targets(
        self,
        client: api.VardrMapClient,
        engagement_id: str,
        target_source: str,
        config: configs.VardrGateConfig,
    ) -> list[str]:
        # The endpoint under test travels inside the test case; surface it as the
        # single "target" so the lifecycle proceeds and operators see what runs.
        request = config.test_case.get("request") or {}
        url = request.get("url")
        if url:
            return [str(url)]
        return [str(config.test_case.get("id", "vardrgate-job"))]

    def running_label(self, targets: list[str], config: configs.VardrGateConfig) -> str:
        return f"vardrgate authorization test against {targets[0] if targets else 'target'}"

    def execute(
        self,
        targets: list[str],
        run_dir: Path,
        config: configs.VardrGateConfig,
        *,
        request_guard: dict | None = None,
        total_timeout: int | None = None,
        execution_deadline: float | None = None,
        tool_provenance: dict | None = None,
    ) -> Path | None:
        output = run_dir / "vardrgate_result.json"
        # Resolve credential references to real values locally, keeping secrets
        # out of the backend. Raises ConfigError if a referenced secret is missing.
        case_snapshot_json = None
        if request_guard is not None:
            # Gate checks local consistency between this unresolved case, the
            # managed plan hash and the resolved literal job.
            case_snapshot_json = json.dumps(
                config.test_case,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
            if hashlib.sha256(case_snapshot_json.encode("utf-8")).hexdigest() != request_guard.get(
                "case_hash"
            ):
                raise runner.ToolError("Managed Gate case changed after plan verification")
            for identity in configs.gate_identities(config.test_case):
                cred = identity.get("credential")
                if isinstance(cred, dict) and any(
                    key in cred and (type(cred[key]) is not str or not cred[key])
                    for key in ("value_env", "value_keychain")
                ):
                    raise runner.ToolError("Managed Gate credential reference is empty")
        test_case = _resolve_identity_secrets(config.test_case, config.engagement_id)
        execution = dict(config.execution)
        # Network access is a choice of the operator running this worker.
        # A backend-supplied config cannot grant private-network access.
        execution["allow_private_targets"] = (
            os.environ.get("VARDRRUNNER_ALLOW_PRIVATE_TARGETS") == "1"
        )
        job: dict[str, Any] = {"config": {"test_case": test_case, "execution": execution}}
        if case_snapshot_json is not None:
            job["config"]["case_snapshot_json"] = case_snapshot_json
        timeout = execution.get("timeout_seconds")
        guard_options: dict[str, Any] = (
            {"request_guard": request_guard} if request_guard is not None else {}
        )
        if execution_deadline is not None:
            guard_options["execution_deadline"] = execution_deadline
        exit_code = runner.run_vardrgate(
            job,
            output,
            timeout=total_timeout
            if total_timeout is not None
            else timeout
            if isinstance(timeout, int)
            else None,
            **guard_options,
        )
        # Bind the result to the reviewed spec, before local secrets were resolved.
        # Keep it in the artifact so crash recovery uploads the same binding.
        result = json.loads(resources.read_report(output).decode("utf-8"))
        if not isinstance(result, dict):
            raise runner.ToolError("VardrGate returned an unexpected result shape")
        if result.get("error") == "execution_in_progress":
            raise runner.ToolError("VardrGate checkpoint is not a final result")
        declared = {
            identity["id"]: identity["preflight"]
            for identity in configs.gate_identities(config.test_case)
            if isinstance(identity, dict) and identity.get("preflight") is not None
        }
        if declared:
            _validate_preflight_result(result, declared, exit_code)
        result["case_hash"] = hashlib.sha256(
            json.dumps(config.test_case, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        result["provenance"] = manifests.evidence_provenance(
            config.test_case,
            result["case_hash"],
            {
                "vardrgate_api_test": {
                    "sha256": (tool_provenance or {}).get("sha256", "unknown"),
                    "version": (tool_provenance or {}).get("version", "unknown"),
                    "hash_basis": (tool_provenance or {}).get("hash_basis", "unknown"),
                }
            },
        )
        output.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
        return output

    def upload(
        self, client: api.VardrMapClient, engagement_id: str, output: Path, job_id: str = ""
    ) -> str:
        result = json.loads(resources.read_report(output).decode("utf-8"))
        if job_id:
            client.post(f"/jobs/{job_id}/upload", json=result)
        findings = result.get("findings") or []
        if self.completion_error(output):
            return "Identity preflight failed; authorization requests were not executed"
        return f"{len(findings)} finding(s)"

    def completion_error(self, output: Path) -> str | None:
        result = json.loads(resources.read_report(output).decode("utf-8"))
        if any(p.get("status") != "passed" for p in result.get("preflight", [])):
            return "Identity preflight failed; review credentials and principal metadata before a new job"
        return None


def _validate_preflight_result(result: dict, declared: dict, exit_code: int) -> None:
    """Refuse missing/contradictory diagnostics instead of silently skipping preflight."""
    rows = result.get("preflight")
    valid = isinstance(rows, list) and len(rows) == len(declared)
    seen: set[str] = set()
    failed = False
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict) or set(row) != {
            "identity_id",
            "status",
            "reason",
            "status_code",
        }:
            valid = False
            continue
        identity = row["identity_id"]
        if not isinstance(identity, str) or identity not in declared or identity in seen:
            valid = False
            continue
        seen.add(identity)
        code = row["status_code"]
        if type(code) is not int or not 0 <= code <= 599:
            valid = False
        if row["status"] == "passed":
            valid = (
                valid
                and row["reason"] == "identity_verified"
                and code == declared[identity]["expected_status"]
            )
        elif row["status"] == "failed":
            failed = True
            valid = valid and row["reason"] in {
                "credential_rejected",
                "identity_mismatch",
                "unexpected_status",
                "execution_error",
            }
        else:
            valid = False
    if failed:
        valid = (
            valid
            and exit_code == 3
            and result.get("executions") == []
            and result.get("findings") == []
        )
    else:
        valid = valid and exit_code == 0
    if not valid:
        raise runner.ToolError("VardrGate identity preflight result was missing or inconsistent")


# Registry: job type → handler. Add a tool by adding a handler here.
REGISTRY: dict[str, ToolHandler[Any]] = {
    h.tool: h
    for h in (
        HttpxHandler(),
        NucleiHandler(),
        NmapHandler(),
        SubfinderHandler(),
        DnsxHandler(),
        NaabuHandler(),
        KatanaHandler(),
        GauHandler(),
        FfufHandler(),
        DalfoxHandler(),
        VardrGateHandler(),
    )
    # Optional tools (Nmap) register only when the operator has opted in.
    if h.tool in runner.ALLOWED_TOOLS
}
