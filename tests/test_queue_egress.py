"""Queue admission and management transport. No scanner or network I/O."""

import os
from unittest.mock import MagicMock, patch

import pytest
import requests
import typer
from requests.adapters import HTTPAdapter
from rich.console import Console
from urllib3.connection import HTTPSConnection
from urllib3.poolmanager import PoolManager

from vardrrunner import api, egress_context
from vardrrunner.commands import jobs

MAP = "https://map.example.test"


@pytest.mark.parametrize("controlled", [False, True])
def test_queue_without_bootstrap_fails_before_contact(controlled):
    client = MagicMock()
    options = dict(controlled=controlled, target_budget=controlled, expiring_grants=True)
    with pytest.raises(egress_context.GuardError):
        jobs._execute_one(client, Console(), {}, True, **options)
    with pytest.raises(egress_context.GuardError):
        jobs.execute_pending_jobs(client, Console(), **options)
    assert client.mock_calls == []
    with patch.object(jobs, "send_heartbeat") as heartbeat, pytest.raises(typer.Exit):
        jobs.run_jobs(**options)
    heartbeat.assert_not_called()


def test_pinned_job_skips_others_before_handling(monkeypatch):
    binding = egress_context.Binding(os.getpid(), "selected", MAP)
    monkeypatch.setattr(egress_context, "_binding", binding)
    client = MagicMock()
    chosen = {"id": "selected"}
    client.pending_jobs.return_value = [None, {"id": "other"}, chosen]
    with patch.object(jobs, "_execute_one") as execute:
        assert jobs.execute_pending_jobs(client, Console()) == 1
        assert execute.call_args.args[2] is chosen
    with pytest.raises(egress_context.GuardError):
        jobs._execute_one(client, Console(), {"id": "other"}, True)
    client.pending_jobs.return_value = [chosen, chosen]
    with pytest.raises(egress_context.GuardError, match="duplicate"):
        jobs.execute_pending_jobs(client, Console())
    client.claim_job.assert_not_called()


def test_fork_does_not_inherit_admission(monkeypatch):
    monkeypatch.setattr(
        egress_context, "_binding", egress_context.Binding(os.getpid() + 1, None, MAP)
    )
    with pytest.raises(egress_context.GuardError):
        egress_context.require()


def test_map_poll_skips_unrelated_rows_before_field_normalization():
    client = api.VardrMapClient(MAP, "fixture")
    with patch.object(client, "get", return_value={"jobs": [None, {"id": "x", "program_id": "e"}]}):
        assert client.pending_jobs(job_id="x") == [
            {"id": "x", "program_id": "e", "engagement_id": "e"}
        ]


def test_map_transport_rejects_redirect_to_another_origin(installed_queue_guard):
    client = api.VardrMapClient(MAP, "fixture", retries=0)
    response = requests.Response()
    response.status_code = 302
    response.url = MAP + "/start"
    response.request = requests.Request("GET", response.url).prepare()
    response.headers["Location"] = "https://other.example.test/end"
    response._content = b""
    with patch.object(HTTPAdapter, "send", return_value=response) as send:
        with pytest.raises(requests.exceptions.InvalidURL, match="refused"):
            client.get("/start")
    assert send.call_count == 1
    assert send.call_args.args[0].url == MAP + "/start"
    assert send.call_args.kwargs["proxies"] == {}


def test_privileged_pool_is_private_and_ignores_proxy_settings(installed_queue_guard):
    session = api.VardrMapClient(MAP, "fixture").session
    adapter = session.get_adapter(MAP)
    assert adapter.poolmanager.pool_classes_by_scheme["https"] is api._MapPool
    assert PoolManager().pool_classes_by_scheme["https"] is not api._MapPool
    request = requests.Request("GET", MAP).prepare()
    with patch.object(HTTPAdapter, "send") as send:
        adapter.send(request, proxies={"https": "http://proxy.example.test"})
    assert send.call_args.kwargs["proxies"] == {}
    for url in ["https://map.example.test:8443", "http://map.example.test"]:
        with pytest.raises(requests.exceptions.InvalidURL, match="refused"):
            adapter.send(requests.Request("GET", url).prepare())


def test_only_map_socket_connect_uses_management_group(monkeypatch, installed_queue_guard):
    active = [egress_context.RUNNER_GID]

    def change(gid):
        previous = active[0]
        if gid != -1:
            active[0] = gid
        return previous

    def fail_connect(_):
        assert active[0] == egress_context.MANAGEMENT_GID
        raise OSError("fixture failure")

    monkeypatch.setattr(egress_context, "_setfsgid", lambda: change)
    monkeypatch.setattr(HTTPSConnection, "_new_conn", fail_connect)
    with pytest.raises(OSError, match="fixture failure"):
        api._MapConnection("map.example.test", 443)._new_conn()
    assert active[0] == egress_context.RUNNER_GID
    with pytest.raises(requests.exceptions.InvalidURL, match="unexpected"):
        api._MapConnection("other.example.test", 443)._new_conn()
