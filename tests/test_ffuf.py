"""ffuf: config validation, wordlist resolution, argv, and result merging.

The report fixture mirrors a real `ffuf -of json` run: a top-level "results"
array whose entries carry `input.FUZZ`, `status`, `length`, `words`, `lines` and
`content-type`. VardrMap's own `parse_ffuf` reads exactly those keys, so the
handler preserves ffuf's spelling rather than inventing a compact shape.
"""

from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from vardrrunner import configs, handlers, resources, runner, toolchain

# Captured before the autouse fixture below replaces it, so the probe's own tests can use it.
_REAL_PROBE = runner.probe_reachable


@pytest.fixture(autouse=True)
def _no_network_probe(monkeypatch):
    """Handler tests use fake hostnames; the real probe has its own tests further down."""
    monkeypatch.setattr(runner, "probe_reachable", lambda url, timeout=10.0: None)


def _report(*paths: str) -> dict:
    return {
        "results": [
            {
                "input": {"FUZZ": path.rsplit("/", 1)[-1]},
                "url": f"https://a.test/{path}",
                "status": 200,
                "length": 12,
                "words": 3,
                "lines": 1,
                "content-type": "text/html",
            }
            for path in paths
        ]
    }


# ── configs ─────────────────────────────────────────────────────────────────


def test_config_defaults():
    cfg = configs.FfufConfig.from_dict({})
    assert cfg.wordlist == "common"
    assert cfg.extensions == ()
    assert cfg.match_codes is None
    assert cfg.rate == configs.FFUF_DEFAULT_RATE
    assert cfg.limit == 100


def test_config_parsing_normalizes_extensions_and_codes():
    cfg = configs.FfufConfig.from_dict(
        {
            "wordlist": " api-paths ",
            "extensions": "php, .bak, php",
            "match_codes": [200, "403", 200],
            "rate": "80",
        }
    )
    assert cfg.wordlist == "api-paths"
    # A bare extension gains its dot, and duplicates collapse.
    assert cfg.extensions == (".php", ".bak")
    assert cfg.match_codes == "200,403"
    assert cfg.rate == 80
    assert configs.FfufConfig.from_dict({"match_codes": "all"}).match_codes == "all"


@pytest.mark.parametrize(
    "bad",
    [
        # A wordlist is a name, and nothing path-shaped may pass for one.
        {"wordlist": "../../etc/passwd"},
        {"wordlist": "/usr/share/wordlists/common.txt"},
        {"wordlist": "C:/wordlists/common.txt"},
        {"wordlist": "sub/dir"},
        {"wordlist": "has space"},
        {"wordlist": "UPPER"},
        {"wordlist": "common.txt"},
        {"wordlist": 7},
        {"extensions": ".php;rm -rf /"},
        {"extensions": "-oN"},
        {"extensions": 3},
        {"match_codes": "20x"},
        {"match_codes": "200,everything"},
        {"match_codes": 3.5},
        {"rate": 0},
        {"rate": configs.FFUF_MAX_RATE + 1},
        {"rate": "fast"},
        {"limit": 0},
    ],
)
def test_config_rejects(bad):
    with pytest.raises(configs.ConfigError):
        configs.FfufConfig.from_dict(bad)


@pytest.mark.parametrize(
    "config, accepted",
    [
        # match_codes takes a bare status code, because a JSON caller naturally
        # sends one and VardrMap accepts it.
        ({"match_codes": 200}, True),
        ({"match_codes": [200, 403]}, True),
        ({"match_codes": "200,403"}, True),
        ({"match_codes": True}, False),
        ({"match_codes": 3.5}, False),
        # An extension is never a number, so there is no scalar form to support.
        ({"extensions": ".php"}, True),
        ({"extensions": [".php"]}, True),
        ({"extensions": 3}, False),
        ({"extensions": True}, False),
    ],
)
def test_accepted_types_match_vardrmaps_validator(config, accepted):
    """The two validators must agree on which types pass.

    VardrMap's `_validate_ffuf_config` has the same table (see its
    `test_accepted_types_match_the_runners`). A type this accepts but the
    backend refuses is a job the operator cannot queue; one the backend accepts
    but this refuses clears queue-time validation and then fails on the
    operator's machine, which is exactly what queue-time validation is for.
    """
    if accepted:
        configs.FfufConfig.from_dict(config)
    else:
        with pytest.raises(configs.ConfigError):
            configs.FfufConfig.from_dict(config)


def test_rate_cannot_be_disabled():
    """There is no value that means "unlimited" — the cap is not optional."""
    assert configs.FfufConfig.from_dict({"rate": ""}).rate == configs.FFUF_DEFAULT_RATE
    with pytest.raises(configs.ConfigError):
        configs.FfufConfig.from_dict({"rate": -1})


# ── base_url ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "target,expected",
    [
        ("app.example.test", "https://app.example.test"),
        ("https://app.example.test/", "https://app.example.test"),
        # Content discovery starts at the root, so a recon URL's path is dropped.
        ("https://app.example.test/login?a=1", "https://app.example.test"),
        ("http://10.0.0.1:8080/a/b", "http://10.0.0.1:8080"),
        ("HTTPS://App.Example.Test", "https://app.example.test"),
        ("http://[::1]:8080/a", "http://[::1]:8080"),
        ("*.example.test", ""),
        ("ftp://example.test", ""),
        # Both of these survive a naive "https://" prefix as userinfo + host.
        ("mailto:a@b.test", ""),
        ("javascript:alert(1)", ""),
        # Credentials in a target are never replayed at the host.
        ("https://user:pw@a.test/x", ""),
        ("https://a.test:notaport/x", ""),
        ("   ", ""),
    ],
)
def test_base_url(target, expected):
    assert runner.base_url(target) == expected


# ── wordlist resolution ─────────────────────────────────────────────────────


@pytest.fixture
def wordlists(monkeypatch, tmp_path):
    directory = tmp_path / "wordlists"
    directory.mkdir()
    monkeypatch.setattr(runner.config, "wordlists_dir", lambda: directory)
    return directory


def test_resolve_wordlist_returns_the_named_file(wordlists):
    (wordlists / "common.txt").write_text("admin\nlogin\n")
    assert runner.resolve_wordlist("common") == wordlists / "common.txt"


def test_resolve_wordlist_missing_names_the_directory(wordlists):
    with pytest.raises(runner.ToolError) as exc:
        runner.resolve_wordlist("common")
    assert str(wordlists / "common.txt") in str(exc.value)


def test_resolve_wordlist_refuses_an_empty_file(wordlists):
    (wordlists / "common.txt").write_text("")
    with pytest.raises(runner.ToolError, match="empty"):
        runner.resolve_wordlist("common")


@pytest.mark.parametrize("name", ["../secrets", "a/b", "", "C:/x", "has space"])
def test_resolve_wordlist_refuses_anything_but_a_name(wordlists, name):
    """Defence in depth: the config gate already refused these."""
    (wordlists / "common.txt").write_text("admin\n")
    with pytest.raises(runner.ToolError):
        runner.resolve_wordlist(name)


def test_resolve_wordlist_never_leaves_its_directory(wordlists, tmp_path):
    """A traversal name must not reach a readable file one level up."""
    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n")
    with pytest.raises(runner.ToolError):
        runner.resolve_wordlist("../outside")


# ── argv ────────────────────────────────────────────────────────────────────


def _capture(monkeypatch):
    seen = SimpleNamespace(cmd=None, tool=None, timeout=None)

    def fake_run(cmd, temp, tool, timeout, *, headers=()):
        seen.cmd, seen.tool, seen.timeout = cmd, tool, timeout

    monkeypatch.setattr(runner, "program", lambda name: f"/managed/{name}")
    monkeypatch.setattr(runner, "_run_tool", fake_run)
    return seen


def test_run_ffuf_argv(monkeypatch, tmp_path):
    seen = _capture(monkeypatch)
    wordlist = tmp_path / "common.txt"
    runner.run_ffuf("https://a.test", tmp_path / "f.json", wordlist, rate=25, timeout=60)
    assert seen.cmd[0] == "/managed/ffuf"
    assert seen.cmd[seen.cmd.index("-u") + 1] == "https://a.test/FUZZ"
    assert seen.cmd[seen.cmd.index("-of") + 1] == "json"
    assert seen.cmd[seen.cmd.index("-o") + 1] == str(tmp_path / "f.json")
    assert seen.cmd[seen.cmd.index("-rate") + 1] == "25"
    # Auto-calibration is not optional: a catch-all 200 would otherwise import
    # thousands of phantom paths into shared recon.
    assert "-ac" in seen.cmd
    assert "-noninteractive" in seen.cmd
    assert seen.timeout == 60
    assert "-e" not in seen.cmd and "-mc" not in seen.cmd


def test_run_ffuf_passes_the_wordlist_as_a_bare_path(monkeypatch, tmp_path):
    """No `-w path:KEYWORD`: a Windows path's own colon makes that form ambiguous."""
    seen = _capture(monkeypatch)
    wordlist = Path("C:/lists/common.txt")
    runner.run_ffuf("https://a.test", tmp_path / "f.json", wordlist)
    assert seen.cmd[seen.cmd.index("-w") + 1] == str(wordlist)
    assert not any(arg.endswith(":FUZZ") for arg in seen.cmd)


def test_run_ffuf_optional_filters(monkeypatch, tmp_path):
    seen = _capture(monkeypatch)
    runner.run_ffuf(
        "https://a.test",
        tmp_path / "f.json",
        tmp_path / "w.txt",
        extensions=(".php", ".bak"),
        match_codes="200,403",
    )
    assert seen.cmd[seen.cmd.index("-e") + 1] == ".php,.bak"
    assert seen.cmd[seen.cmd.index("-mc") + 1] == "200,403"


# ── handler ─────────────────────────────────────────────────────────────────


def test_handler_is_registered_and_installable():
    assert "ffuf" in handlers.REGISTRY
    assert "ffuf" in runner.ALLOWED_TOOLS
    assert toolchain.manageable("ffuf")


def test_resolve_targets_collapses_recon_urls_to_unique_roots(monkeypatch):
    handler = handlers.REGISTRY["ffuf"]
    monkeypatch.setattr(
        handlers,
        "_resolve_standard",
        lambda *a, **k: [
            "https://a.test/login",
            "https://a.test/admin",  # same root — fuzzing it twice doubles the load
            "http://b.test:8080/x",
            "*.c.test",  # a wildcard is not a host
            "",
        ],
    )
    cfg = configs.FfufConfig.from_dict({})
    assert handler.resolve_targets(MagicMock(), "e1", "recon", cfg) == [
        "https://a.test",
        "http://b.test:8080",
    ]


def test_execute_runs_once_per_target_and_merges_results(monkeypatch, tmp_path):
    handler = handlers.REGISTRY["ffuf"]
    monkeypatch.setattr(runner, "resolve_wordlist", lambda name: tmp_path / f"{name}.txt")
    calls = []

    def fake_run(target, output, wordlist, **kwargs):
        calls.append((target, kwargs["rate"]))
        # The second target rediscovers /admin; it must be stored once.
        paths = ["admin", "login"] if target == "https://a.test" else ["admin", "backup"]
        output.write_text(json.dumps(_report(*paths)))

    monkeypatch.setattr(runner, "run_ffuf", fake_run)
    cfg = configs.FfufConfig.from_dict({"rate": 10})
    out = handler.execute(["https://a.test", "https://b.test"], tmp_path, cfg)

    assert [c[0] for c in calls] == ["https://a.test", "https://b.test"]
    assert {c[1] for c in calls} == {10}
    records = [json.loads(line) for line in out.read_text().splitlines()]
    assert [r["input"]["FUZZ"] for r in records] == ["admin", "login", "backup"]
    # ffuf's own key spelling survives, so VardrMap's parse_ffuf needs no change.
    assert records[0]["content-type"] == "text/html"
    assert records[0]["status"] == 200


def test_merged_results_share_one_artifact_budget(monkeypatch, tmp_path):
    monkeypatch.setattr(runner, "resolve_wordlist", lambda name: tmp_path / name)

    def write_report(target, output, *args, **kwargs):
        output.write_text(json.dumps(_report(target)))

    monkeypatch.setattr(runner, "run_ffuf", write_report)
    one_report_bytes = len(json.dumps(_report("one")))
    with (
        resources.report_limit(one_report_bytes),
        pytest.raises(resources.ResourceLimitError, match="merged ffuf"),
    ):
        handlers.FfufHandler().execute(["one", "two"], tmp_path, configs.FfufConfig())
    assert not (tmp_path / "ffuf_import.jsonl").exists()


def test_execute_returns_none_when_nothing_was_found(monkeypatch, tmp_path):
    handler = handlers.REGISTRY["ffuf"]
    monkeypatch.setattr(runner, "resolve_wordlist", lambda name: tmp_path / "w.txt")
    monkeypatch.setattr(
        runner,
        "run_ffuf",
        lambda target, output, wordlist, **kw: output.write_text(json.dumps({"results": []})),
    )
    assert handler.execute(["https://a.test"], tmp_path, configs.FfufConfig.from_dict({})) is None


def test_execute_propagates_a_tool_failure_instead_of_skipping_a_target(monkeypatch, tmp_path):
    """Quietly skipping a host would report coverage the engagement does not have."""
    handler = handlers.REGISTRY["ffuf"]
    monkeypatch.setattr(runner, "resolve_wordlist", lambda name: tmp_path / "w.txt")

    def boom(target, output, wordlist, **kwargs):
        raise runner.ToolError("ffuf exited with code 2")

    monkeypatch.setattr(runner, "run_ffuf", boom)
    with pytest.raises(runner.ToolError):
        handler.execute(["https://a.test"], tmp_path, configs.FfufConfig.from_dict({}))


def test_execute_fails_when_the_wordlist_is_missing(monkeypatch, tmp_path, wordlists):
    handler = handlers.REGISTRY["ffuf"]
    called = []
    monkeypatch.setattr(runner, "run_ffuf", lambda *a, **k: called.append(a))
    with pytest.raises(runner.ToolError, match="not installed"):
        handler.execute(["https://a.test"], tmp_path, configs.FfufConfig.from_dict({}))
    assert called == []  # nothing was ever launched at the target


@pytest.mark.parametrize(
    "report",
    [
        "not json at all",
        json.dumps({"results": "nope"}),
        json.dumps({}),
        json.dumps([{"url": "https://a.test/x"}]),
    ],
)
def test_an_unreadable_report_fails_rather_than_reporting_no_matches(tmp_path, report):
    """ "Nothing found" and "outcome unknown" must not look the same.

    Returning [] for a broken report would finish the job green while claiming
    this host has nothing on it — recorded as coverage the scan never achieved.
    """
    path = tmp_path / "f.json"
    path.write_text(report)
    with pytest.raises(runner.ToolError, match="unknown"):
        list(handlers._ffuf_records(path))


def test_a_missing_report_fails(tmp_path):
    with pytest.raises(runner.ToolError, match="unknown"):
        list(handlers._ffuf_records(tmp_path / "absent.json"))


def test_a_valid_empty_report_is_a_real_empty_result(tmp_path):
    """This is the case that legitimately means "ffuf found no matches"."""
    path = tmp_path / "f.json"
    path.write_text(json.dumps({"results": []}))
    assert list(handlers._ffuf_records(path)) == []


def test_one_malformed_entry_does_not_discard_the_rest(tmp_path):
    """The report parsed, so the run is accounted for; skip the bad row only."""
    path = tmp_path / "f.json"
    path.write_text(
        json.dumps(
            {"results": [{"no_url": 1}, "string", {"url": ""}, *_report("admin")["results"]]}
        )
    )
    records = list(handlers._ffuf_records(path))
    assert [r["url"] for r in records] == ["https://a.test/admin"]


def test_all_advertised_ffuf_entries_unusable_is_unknown(tmp_path):
    path = tmp_path / "ffuf.json"
    path.write_text(json.dumps({"results": [None, {"status": 200}]}))
    with pytest.raises(runner.ToolError, match="unknown"):
        list(handlers._ffuf_records(path))


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity", "1e999"])
def test_ffuf_report_rejects_nonfinite_numbers(tmp_path, constant):
    path = tmp_path / "ffuf.json"
    path.write_text('{"results":[],"meta":' + constant + "}")
    with pytest.raises(runner.ToolError, match="unknown"):
        list(handlers._ffuf_records(path))


def test_large_report_streams_without_whole_file_read(monkeypatch, tmp_path):
    import tracemalloc

    monkeypatch.setattr(runner, "resolve_wordlist", lambda name: tmp_path / "words")
    monkeypatch.setattr(
        resources,
        "read_report",
        lambda path: (_ for _ in ()).throw(AssertionError("whole report read")),
    )

    def write_report(target, output, *args, **kwargs):
        with output.open("w") as report:
            report.write('{"results":[')
            for index in range(5000):
                if index:
                    report.write(",")
                report.write(
                    json.dumps({"url": f"https://a.test/{index}", "status": 200, "pad": "x" * 2048})
                )
            report.write("]}")

    monkeypatch.setattr(runner, "run_ffuf", write_report)
    tracemalloc.start()
    try:
        output = handlers.FfufHandler().execute(["https://a.test"], tmp_path, configs.FfufConfig())
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert output is not None
    assert (tmp_path / "ffuf.1.json").stat().st_size > 10 * 1024**2
    assert peak < 8 * 1024**2
    with output.open() as report:
        lines = sum(1 for _ in report)
    assert lines == 5000


def test_malformed_tail_discards_partial_merged_report(monkeypatch, tmp_path):
    monkeypatch.setattr(runner, "resolve_wordlist", lambda name: tmp_path / "words")
    monkeypatch.setattr(
        runner,
        "run_ffuf",
        lambda target, output, *args, **kwargs: output.write_text(
            '{"results":[{"url":"https://a.test/admin"}]} garbage'
        ),
    )
    with pytest.raises(runner.ToolError, match="not valid JSON"):
        handlers.FfufHandler().execute(["https://a.test"], tmp_path, configs.FfufConfig())
    assert not (tmp_path / "ffuf_import.jsonl").exists()


def test_excess_json_nesting_is_rejected(tmp_path):
    path = tmp_path / "ffuf.json"
    path.write_text('{"results":[' + "[" * 129 + "0" + "]" * 129 + "]}")
    with pytest.raises(resources.ResourceLimitError, match="nesting limit"):
        list(handlers._ffuf_records(path))


def test_json_stream_handles_byte_boundaries_and_nested_fields(monkeypatch, tmp_path):
    original = resources._BoundedReportReader.read
    monkeypatch.setattr(
        resources._BoundedReportReader,
        "read",
        lambda self, size=-1: original(self, min(size, 1)),
    )
    path = tmp_path / "ffuf.json"
    path.write_text(
        '{"meta":{"message":"bracket ] and escaped \\" quote"},'
        '"results":[1e+2,{"url":"https://a.test/café\\uD83D\\uDE00",'
        '"input":{"FUZZ":"nested"},"status":200}],"other":[1,{"x":[2,3]}]}',
        encoding="utf-8",
    )
    assert list(handlers._ffuf_records(path)) == [
        {
            "url": "https://a.test/café😀",
            "input": {"FUZZ": "nested"},
            "status": 200,
            "length": None,
            "words": None,
            "lines": None,
            "content-type": "",
        }
    ]


@pytest.mark.parametrize(
    "report",
    ['{"results":[{"url":"https://a.test/"}]', '{"results":[],}', '{"results":[1,]}'],
)
def test_truncated_and_malformed_json_stream_fails(tmp_path, report):
    path = tmp_path / "ffuf.json"
    path.write_text(report)
    with pytest.raises(runner.ToolError, match="unknown"):
        list(handlers._ffuf_records(path))


def test_invalid_utf8_report_cannot_count_as_clean(tmp_path):
    path = tmp_path / "ffuf.json"
    path.write_bytes(b'{"results":[],"meta":"\xff"}')
    with pytest.raises(runner.ToolError, match="unknown"):
        list(handlers._ffuf_records(path))


def test_json_stream_bounds_one_value_and_total_records(monkeypatch, tmp_path):
    path = tmp_path / "ffuf.json"
    path.write_text(json.dumps({"results": [{"url": "https://a.test/" + "x" * 128}]}))
    monkeypatch.setattr(resources, "MAX_JSON_VALUE_CHARS", 64)
    with pytest.raises(resources.ResourceLimitError, match="value exceeds"):
        list(handlers._ffuf_records(path))
    monkeypatch.setattr(resources, "MAX_JSON_VALUE_CHARS", 2 * 1024**2)
    monkeypatch.setattr(resources, "MAX_REPORT_LINES", 2)
    path.write_text(json.dumps({"results": [1, 2, 3]}))
    with pytest.raises(resources.ResourceLimitError, match="record count"):
        list(handlers._ffuf_records(path))


def test_execute_fails_the_job_when_a_report_is_unreadable(monkeypatch, tmp_path):
    handler = handlers.REGISTRY["ffuf"]
    monkeypatch.setattr(runner, "resolve_wordlist", lambda name: tmp_path / "w.txt")
    # ffuf "succeeds" but writes nothing readable — the job must not go green.
    monkeypatch.setattr(runner, "run_ffuf", lambda target, output, wordlist, **kw: None)
    with pytest.raises(runner.ToolError):
        handler.execute(["https://a.test"], tmp_path, configs.FfufConfig.from_dict({}))


def test_upload_chunks_and_reports_the_count(monkeypatch, tmp_path):
    handler = handlers.REGISTRY["ffuf"]
    seen = {}

    def fake_chunks(client, engagement_id, tool, output, max_bytes=None, job_id=""):
        seen.update(tool=tool, job_id=job_id)
        return 7

    monkeypatch.setattr(handlers, "_upload_jsonl_in_chunks", fake_chunks)
    path = tmp_path / "ffuf_import.jsonl"
    path.write_text("")
    assert handler.upload(MagicMock(), "e1", path, job_id="j1") == "imported 7 path(s)"
    assert seen == {"tool": "ffuf", "job_id": "j1"}


def test_handoff_targets_are_the_discovered_urls(tmp_path):
    handler = handlers.REGISTRY["ffuf"]
    path = tmp_path / "ffuf_import.jsonl"
    path.write_text(
        '{"url": "https://a.test/admin"}\n{"url": "https://a.test/admin"}\n{"url": "x"}\n'
    )
    assert handler.extract_handoff_targets(path) == ["https://a.test/admin", "x"]


def test_running_label_states_the_rate_and_wordlist():
    handler = handlers.REGISTRY["ffuf"]
    cfg = configs.FfufConfig.from_dict({"wordlist": "api", "extensions": ".php", "rate": 20})
    label = handler.running_label(["https://a.test"], cfg)
    assert "api" in label and ".php" in label and "20 req/s" in label


# ── manifest ────────────────────────────────────────────────────────────────


def test_version_flag_may_be_uppercase():
    """ffuf's version flag is `-V`; the validator allowed only lowercase before."""
    entry = {
        "version": "2.3.0",
        "binary": "ffuf",
        "version_args": ["-V"],
        "platforms": {"linux-amd64": {"url": "https://example.test/a.tar.gz", "sha256": "0" * 64}},
    }
    toolchain.validate_manifest(
        {"schema_version": toolchain.SCHEMA_VERSION, "tools": {"ffuf": entry}}
    )


@pytest.mark.parametrize("args", [["-w=x"], ["--out file"], ["version"], ["-"], [""], ["-V;id"]])
def test_version_args_still_reject_anything_but_a_bare_flag(args):
    entry = {
        "version": "1.0.0",
        "binary": "ffuf",
        "version_args": args,
        "platforms": {"linux-amd64": {"url": "https://example.test/a.tar.gz", "sha256": "0" * 64}},
    }
    with pytest.raises(toolchain.ToolchainError, match="version_args"):
        toolchain.validate_manifest(
            {"schema_version": toolchain.SCHEMA_VERSION, "tools": {"ffuf": entry}}
        )


def test_ffuf_is_pinned_for_every_supported_platform():
    entry = toolchain.load_manifest()["tools"]["ffuf"]
    assert entry["version_args"] == ["-V"]
    assert set(entry["platforms"]) == {
        "linux-amd64",
        "linux-arm64",
        "macos-amd64",
        "macos-arm64",
        "windows-amd64",
    }


# ── reachability probe ──────────────────────────────────────────────────────
#
# ffuf exits 0 and writes a valid empty report for a host that refuses the
# connection, so "nothing found" cannot be told from "could not look". Each target
# is probed once first; any HTTP answer counts as reachable.


class _Answers(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.seen.append((self.command, self.path, self.headers.get("User-Agent")))
        status = int(self.path.strip("/") or 200)
        self.send_response(status)
        if 300 <= status < 400:
            # A redirect to a host that is not there: following it would fail, but the
            # first host did answer.
            self.send_header("Location", "http://127.0.0.1:9/never")
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture
def answering_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Answers)
    server.seen = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("status", [200, 301, 302, 403, 404, 500, 503])
def test_any_http_answer_counts_as_reachable(answering_server, status):
    """The question is only whether something answered, not what it said."""
    server, base = answering_server
    assert _REAL_PROBE(f"{base}/{status}") is None


def test_a_redirect_is_not_followed(answering_server):
    """ffuf does not follow redirects by default; a dead second host must not fail the probe."""
    server, base = answering_server
    assert _REAL_PROBE(f"{base}/302") is None
    assert len(server.seen) == 1


def test_the_probe_is_a_single_identified_get(answering_server):
    server, base = answering_server
    _REAL_PROBE(f"{base}/200")
    assert server.seen == [("GET", "/200", "VardrRunner-reachability-probe")]


def test_a_refused_connection_is_unreachable_with_a_reason():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    reason = _REAL_PROBE(f"http://127.0.0.1:{port}", timeout=5)
    # The wording is the OS's (and Windows can take ~2s to report a refusal), so only the
    # contract is asserted: it is unreachable, and the reason names an error class.
    assert reason and "Error" in reason


def test_a_host_that_accepts_but_never_answers_times_out():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen(1)  # the OS completes the handshake; nothing ever replies
        reason = _REAL_PROBE(f"http://127.0.0.1:{s.getsockname()[1]}", timeout=0.4)
    assert reason and "time" in reason.lower()


def test_speaking_tls_to_a_plain_http_port_is_unreachable(answering_server):
    """A failed TLS *handshake* is still unreachable; only an untrusted certificate is not."""
    server, base = answering_server
    assert _REAL_PROBE(base.replace("http://", "https://"), timeout=2)


def test_speaking_plain_http_to_a_tls_port_is_unreachable():
    pytest.importorskip("cryptography")
    from tests import tlsfixture

    server, base = tlsfixture.https_server(_Answers)
    try:
        assert _REAL_PROBE(base.replace("https://", "http://"), timeout=3)
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("kind", ["self-signed", "expired", "hostname-mismatch"])
def test_an_untrusted_certificate_is_still_reachable(kind):
    """Pinned ffuf does not verify TLS, so neither does the probe.

    Checked against the real binary (2.3.0): it scanned a self-signed, an expired and a
    hostname-mismatched certificate and found the same paths on each. A verifying probe
    failed jobs on exactly the self-signed hosts pentests are full of, on the strength of
    an assumption nobody had tested. See tests/test_smoke_ffuf.py for the real-binary half.
    """
    pytest.importorskip("cryptography")
    from tests import tlsfixture

    server, base = tlsfixture.https_server(_Answers, kind)
    try:
        assert _REAL_PROBE(f"{base}/200", timeout=5) is None
        assert [path for _, path, _ in server.seen] == ["/200"]
    finally:
        server.shutdown()
        server.server_close()


def test_the_probe_context_does_not_verify_and_sends_no_credentials(monkeypatch):
    """The unverified context is only acceptable because the probe sends nothing sensitive."""
    context = runner._unverified_tls()
    assert context.verify_mode == runner.ssl.CERT_NONE and context.check_hostname is False
    request = runner.urllib.request.Request(
        "https://a.test", method="GET", headers={"User-Agent": "VardrRunner-reachability-probe"}
    )
    assert set(request.headers) == {"User-agent"} and request.data is None


def test_an_unreachable_target_fails_the_job_before_any_fuzzing(monkeypatch, tmp_path):
    handler = handlers.REGISTRY["ffuf"]
    monkeypatch.setattr(runner, "resolve_wordlist", lambda name: tmp_path / "w.txt")
    monkeypatch.setattr(
        runner, "probe_reachable", lambda url, timeout=10.0: "ConnectionRefusedError: no"
    )
    fuzzed = []
    monkeypatch.setattr(runner, "run_ffuf", lambda *a, **k: fuzzed.append(a))
    with pytest.raises(
        runner.ToolError, match=r"https://a\.test is unreachable.*ConnectionRefusedError"
    ):
        handler.execute(["https://a.test"], tmp_path, configs.FfufConfig.from_dict({}))
    assert fuzzed == [], "no fuzzing traffic may be sent at a target that did not answer"


def test_the_message_explains_why_an_empty_result_would_have_been_misleading(monkeypatch, tmp_path):
    handler = handlers.REGISTRY["ffuf"]
    monkeypatch.setattr(runner, "resolve_wordlist", lambda name: tmp_path / "w.txt")
    monkeypatch.setattr(runner, "probe_reachable", lambda url, timeout=10.0: "TimeoutError: slow")
    with pytest.raises(runner.ToolError, match="indistinguishable"):
        handler.execute(["https://a.test"], tmp_path, configs.FfufConfig.from_dict({}))


def test_each_target_is_probed_once_and_before_its_own_run(monkeypatch, tmp_path):
    handler = handlers.REGISTRY["ffuf"]
    monkeypatch.setattr(runner, "resolve_wordlist", lambda name: tmp_path / "w.txt")
    order = []
    monkeypatch.setattr(
        runner, "probe_reachable", lambda url, timeout=10.0: order.append(("probe", url))
    )

    def fake_run(target, output, wordlist, **kw):
        order.append(("run", target))
        output.write_text(json.dumps({"results": []}))

    monkeypatch.setattr(runner, "run_ffuf", fake_run)
    handler.execute(
        ["https://a.test", "https://b.test"], tmp_path, configs.FfufConfig.from_dict({})
    )
    assert order == [
        ("probe", "https://a.test"),
        ("run", "https://a.test"),
        ("probe", "https://b.test"),
        ("run", "https://b.test"),
    ]


def test_a_later_unreachable_target_fails_the_whole_job(monkeypatch, tmp_path):
    """Consistent with a non-zero exit: skipping a host would report coverage that does not exist."""
    handler = handlers.REGISTRY["ffuf"]
    monkeypatch.setattr(runner, "resolve_wordlist", lambda name: tmp_path / "w.txt")
    monkeypatch.setattr(
        runner, "probe_reachable", lambda url, timeout=10.0: "down" if "b.test" in url else None
    )
    monkeypatch.setattr(
        runner, "run_ffuf", lambda t, o, w, **k: o.write_text(json.dumps({"results": []}))
    )
    with pytest.raises(runner.ToolError, match=r"b\.test is unreachable"):
        handler.execute(
            ["https://a.test", "https://b.test"], tmp_path, configs.FfufConfig.from_dict({})
        )
