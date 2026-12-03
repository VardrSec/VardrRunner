from types import SimpleNamespace
from unittest.mock import patch

import pytest

from vardrrunner import handlers, resources, runner


def test_default_limits(monkeypatch):
    for name in (
        resources.ENV_MAX_TARGETS,
        resources.ENV_MAX_ARTIFACT_MB,
        resources.ENV_MAX_CONCURRENT_JOBS,
        resources.ENV_MIN_FREE_DISK_MB,
    ):
        monkeypatch.delenv(name, raising=False)
    assert resources.load_limits() == resources.DEFAULT_LIMITS


def test_environment_limits(monkeypatch):
    monkeypatch.setenv(resources.ENV_MAX_TARGETS, "12")
    monkeypatch.setenv(resources.ENV_MAX_ARTIFACT_MB, "3")
    monkeypatch.setenv(resources.ENV_MAX_CONCURRENT_JOBS, "2")
    monkeypatch.setenv(resources.ENV_MIN_FREE_DISK_MB, "4")
    limits = resources.load_limits()
    assert limits.max_targets == 12
    assert limits.max_artifact_bytes == 3 * 1024**2
    assert limits.max_concurrent_jobs == 2
    assert limits.min_free_disk_bytes == 4 * 1024**2


@pytest.mark.parametrize(
    ("name", "value"),
    [
        (resources.ENV_MAX_TARGETS, "zero"),
        (resources.ENV_MAX_TARGETS, "0"),
        (resources.ENV_MAX_ARTIFACT_MB, "10241"),
        (resources.ENV_MAX_CONCURRENT_JOBS, "9"),
        (resources.ENV_MIN_FREE_DISK_MB, "-1"),
    ],
)
def test_invalid_environment_limits_fail_closed(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(resources.ResourceLimitError, match=name):
        resources.load_limits()


def test_free_space_uses_existing_parent_and_returns_free_bytes(tmp_path):
    free = 900 * 1024**2
    with patch(
        "vardrrunner.resources.shutil.disk_usage", return_value=SimpleNamespace(free=free)
    ) as du:
        assert resources.ensure_free_space(tmp_path / "future" / "run", 500) == free
    du.assert_called_once_with(tmp_path)


def test_free_space_breach_and_lookup_failure_are_classified(tmp_path):
    with patch("vardrrunner.resources.shutil.disk_usage", return_value=SimpleNamespace(free=10)):
        with pytest.raises(resources.ResourceLimitError, match="reserve breached"):
            resources.ensure_free_space(tmp_path, 11)
    with patch("vardrrunner.resources.shutil.disk_usage", side_effect=OSError("disk gone")):
        with pytest.raises(resources.ResourceLimitError, match="determine"):
            resources.ensure_free_space(tmp_path, 0)


def test_artifact_limit(tmp_path):
    artifact = tmp_path / "output.jsonl"
    artifact.write_bytes(b"1234")
    assert resources.enforce_artifact(artifact, 4) == 4
    with pytest.raises(resources.ResourceLimitError, match="artifact exceeds"):
        resources.enforce_artifact(artifact, 3)
    with pytest.raises(resources.ResourceLimitError, match="inspect"):
        resources.enforce_artifact(tmp_path / "missing", 3)


@pytest.mark.parametrize(
    "parse",
    [
        lambda path: list(handlers._ffuf_records(path)),
        handlers._read_dalfox_findings,
        handlers.VardrGateHandler().completion_error,
        lambda path: list(runner.iter_jsonl_objects(path)),
    ],
)
def test_oversized_tool_output_is_rejected_before_read_or_parse(tmp_path, parse):
    report = tmp_path / "report"
    report.write_bytes(b"{}\n{}\n")
    with (
        resources.report_limit(4),
        report.open("rb") as stream,
        patch.object(type(report), "open", return_value=stream),
        patch.object(stream, "read", side_effect=AssertionError("read oversized report")),
        patch.object(stream, "readline", side_effect=AssertionError("read oversized report")),
        patch("json.loads", side_effect=AssertionError("parsed oversized report")),
        pytest.raises(resources.ResourceLimitError, match="artifact exceeds"),
    ):
        parse(report)


def test_jsonl_rejects_long_line_before_parsing(tmp_path, monkeypatch):
    report = tmp_path / "report"
    report.write_bytes(b" " * 16)
    monkeypatch.setattr(resources, "MAX_REPORT_LINE_BYTES", 8)
    with (
        patch("json.loads", side_effect=AssertionError("parsed oversized line")),
        pytest.raises(resources.ResourceLimitError, match="line exceeds"),
    ):
        list(runner.iter_jsonl_objects(report))


def test_jsonl_bounds_include_blank_lines_and_accept_exact_limits(tmp_path, monkeypatch):
    report = tmp_path / "report"
    report.write_bytes(b"{}\r\n\n")
    monkeypatch.setattr(resources, "MAX_REPORT_LINE_BYTES", 4)
    monkeypatch.setattr(resources, "MAX_REPORT_LINES", 2)
    with resources.report_limit(5):
        assert list(runner.iter_jsonl_objects(report)) == [{}]
    report.write_bytes(b"\n\n{}")
    with pytest.raises(resources.ResourceLimitError, match="line count"):
        list(runner.iter_jsonl_objects(report))


def test_readers_reject_growth_after_size_check(tmp_path):
    report = tmp_path / "report"
    report.write_bytes(b"12345")
    with resources.report_limit(4), patch("os.fstat", return_value=SimpleNamespace(st_size=4)):
        with pytest.raises(resources.ResourceLimitError, match="size changed"):
            resources.read_report(report)
        with pytest.raises(resources.ResourceLimitError, match="artifact exceeds"):
            list(resources.report_lines(report))


def test_line_reader_rejects_truncation_after_size_check(tmp_path):
    report = tmp_path / "report.jsonl"
    report.write_bytes(b"{}\n")
    with patch("os.fstat", return_value=SimpleNamespace(st_size=4)):
        with pytest.raises(resources.ResourceLimitError, match="size changed"):
            list(runner.iter_jsonl_objects(report))


def test_streaming_reader_uses_bounded_reads_and_rejects_size_drift(tmp_path):
    report = tmp_path / "report"
    report.write_bytes(b"abc")
    with resources.report_stream(report) as stream:
        assert stream.read(10_000_000) == b"abc"
        assert stream.read(1) == b""
    with (
        patch("os.fstat", return_value=SimpleNamespace(st_size=2)),
        pytest.raises(resources.ResourceLimitError, match="size changed"),
    ):
        with resources.report_stream(report) as stream:
            stream.read(10)
