"""Exercise the queue bootstrap's fail-closed paths without host privileges or sockets."""

import json
import socket
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from vardrrunner import egress_bootstrap as bootstrap


def test_firewall_collects_namespace_addresses(monkeypatch):
    monkeypatch.setenv("VARDRMAP_URL", "https://map.fixture.test:8443")
    monkeypatch.setenv("VARDRRUNNER_INFRA_NETWORKS", "192.0.2.100")
    monkeypatch.setenv("VARDRRUNNER_PROTECTED_NETWORKS", "198.51.100.0/24")
    lookup = Mock(
        side_effect=[
            [(None, None, None, "", ("192.0.2.2", 0))],
            socket.gaierror(socket.EAI_NONAME, "fixture"),
            [(None, None, None, "", ("192.0.2.3", 0))],
        ]
    )
    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    interfaces = [{"addr_info": [{"local": "192.0.2.4", "broadcast": "192.0.2.255"}]}]
    replies = [interfaces, [{"gateway": "192.0.2.1"}], [{"gateway": "2001:db8::1"}]]
    run = Mock(side_effect=[SimpleNamespace(stdout=json.dumps(item)) for item in replies])
    monkeypatch.setattr(bootstrap.subprocess, "run", run)
    monkeypatch.setattr(bootstrap.Path, "read_text", lambda path: "nameserver 127.0.0.11\n")
    ruleset = Mock(return_value="fixture rules")
    monkeypatch.setattr(bootstrap.egress_rules, "ruleset", ruleset)
    assert bootstrap.firewall([]) == "fixture rules"
    ruleset.assert_called_once_with(
        [*bootstrap.DEFAULT_PROTECTED_NETWORKS, "198.51.100.0/24"],
        [],
        ["192.0.2.2"],
        8443,
        ["127.0.0.11"],
        hard_protected=[
            "192.0.2.100",
            "192.0.2.4",
            "192.0.2.255",
            "192.0.2.1",
            "2001:db8::1",
            "192.0.2.3",
        ],
    )


@pytest.mark.parametrize("invalid", [{"PATH": "value"}, {"x": None}, [], {"x": "a\0b"}])
def test_staged_environment_validates_before_updating(monkeypatch, invalid):
    environment = {"VARDR_QUEUE_INPUT_JSON": json.dumps(invalid)}
    monkeypatch.setattr(bootstrap, "os", SimpleNamespace(environ=environment))
    with pytest.raises(ValueError):
        bootstrap.load_job_environment()
    assert environment == {}
    environment["VARDR_QUEUE_INPUT_JSON"] = json.dumps({"JOB_SETTING": "enabled"})
    bootstrap.load_job_environment()
    assert environment == {"JOB_SETTING": "enabled"}
    bootstrap.load_job_environment()
    environment["VARDR_QUEUE_INPUT_JSON"] = " " * 65537
    with pytest.raises(ValueError, match="64 KiB"):
        bootstrap.load_job_environment()


@pytest.mark.parametrize("capability,groups", [(0, []), (1, []), (0, [42])])
def test_privilege_drop_checks_kernel_state(monkeypatch, capability, groups):
    monkeypatch.setattr(bootstrap, "sys", SimpleNamespace(platform="linux"))
    os_calls = Mock()
    os_calls.getgroups.return_value = groups
    os_calls.getresgid.return_value = (10001, 10001, 10002)
    os_calls.getresuid.return_value = (10001, 10001, 10001)
    monkeypatch.setattr(bootstrap, "os", os_calls)
    kernel = Mock()
    kernel.prctl.return_value = 0
    monkeypatch.setattr(bootstrap.ctypes, "CDLL", lambda *args, **kwargs: kernel)
    status = "\n".join(
        f"{key}: {capability if key == 'CapEff' else 0}"
        for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
    )
    status += "\nNoNewPrivs: 1"
    monkeypatch.setattr(
        bootstrap.Path, "read_text", lambda path: "1" if path.name == "cap_last_cap" else status
    )
    if capability or groups:
        with pytest.raises(RuntimeError):
            bootstrap.drop_privileges()
    else:
        bootstrap.drop_privileges()
    assert kernel.prctl.call_args_list == [
        call(38, 1, 0, 0, 0),
        call(24, 0, 0, 0, 0),
        call(24, 1, 0, 0, 0),
        call(4, 0, 0, 0, 0),
    ]
    os_calls.setgroups.assert_called_once_with([])
    os_calls.setresgid.assert_called_once_with(10001, 10001, 10002)
    os_calls.setresuid.assert_called_once_with(10001, 10001, 10001)


def test_bootstrap_aborts_before_application_on_filter_error(monkeypatch):
    sys = SimpleNamespace(
        platform="linux", flags=SimpleNamespace(isolated=True), argv=["runner", "jobs", "run"]
    )
    monkeypatch.setattr(bootstrap, "sys", sys)
    monkeypatch.setattr(bootstrap, "os", SimpleNamespace(geteuid=lambda: 0))
    monkeypatch.setattr(bootstrap, "load_grant", lambda path: ("job", []))
    monkeypatch.setattr(bootstrap, "firewall", lambda grants: "fixture rules")
    run = Mock(side_effect=OSError("private fixture details"))
    monkeypatch.setattr(bootstrap.subprocess, "run", run)
    drop = Mock()
    monkeypatch.setattr(bootstrap, "drop_privileges", drop)
    with pytest.raises(SystemExit) as failed:
        bootstrap.main()
    assert str(failed.value) == "Ordinary queue network protection failed (OSError)"
    drop.assert_not_called()
    run.assert_called_once_with(
        ["/usr/sbin/nft", "-f", "-"],
        input="fixture rules",
        text=True,
        env={"PATH": "/usr/sbin:/usr/bin"},
        check=True,
        timeout=10,
    )
    run.side_effect = None
    assert bootstrap.install() == "job"
    drop.assert_called_once_with()
    sys.argv = ["runner", "jobs", "list"]
    with pytest.raises(SystemExit, match="guarded"):
        bootstrap.main()


def test_guard_handoff_requires_isolated_identity_and_https(monkeypatch):
    from vardrrunner import egress_context

    identity = SimpleNamespace(
        getresuid=lambda: (10001, 10001, 10001),
        getresgid=lambda: (10001, 10001, 10002),
        getpid=lambda: 1234,
    )
    monkeypatch.setattr(egress_context, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(egress_context, "os", identity)
    monkeypatch.setattr(egress_context, "_setfsgid", lambda: lambda gid: 10001)
    monkeypatch.setattr(egress_context, "_binding", None)
    with pytest.raises(egress_context.GuardError, match="HTTPS"):
        egress_context.activate("job", "http://map.fixture.test")
    with pytest.raises(egress_context.GuardError, match="handoff"):
        egress_context.activate("", "https://map.fixture.test")
    egress_context.activate("job", "https://map.fixture.test")
    assert egress_context.require() == egress_context.Binding(
        1234, "job", "https://map.fixture.test"
    )
    with pytest.raises(egress_context.GuardError, match="handoff"):
        egress_context.activate("another", "https://map.fixture.test")


def test_missing_grant_is_empty_and_invalid_grant_aborts(monkeypatch):
    read = Mock(side_effect=[None, b"{}"])
    monkeypatch.setattr(bootstrap, "_optional_file", read)
    assert bootstrap.load_grant(bootstrap.GRANT_FILE) == (None, [])
    with pytest.raises(ValueError, match="fields"):
        bootstrap.load_grant(bootstrap.GRANT_FILE)
