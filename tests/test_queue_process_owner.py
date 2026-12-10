"""Safety checks for observing the selected run's Linux descendants."""

import sys
from unittest.mock import Mock

import pytest

from vardrrunner import execution_control, queue_process_owner, runner


@pytest.mark.skipif(sys.platform != "linux", reason="exercises the Linux process owner")
def test_a_failed_child_readback_cannot_confirm_stop(monkeypatch):
    process = Mock(pid=123, poll=Mock(return_value=0))
    control = Mock(stop_reason=Mock(return_value="remote_stop_requested"))
    monkeypatch.setattr(queue_process_owner, "active", lambda: True)
    monkeypatch.setattr(queue_process_owner, "_empty", Mock(side_effect=[True, PermissionError()]))
    monkeypatch.setattr(queue_process_owner, "_signal_group", Mock())
    monkeypatch.setattr(runner, "_spawn_tool", Mock(return_value=process))

    with pytest.raises(execution_control.ExecutionStopped) as stopped:
        queue_process_owner.run(["fixture"], 30, None, control)

    assert not stopped.value.confirmed
    assert not stopped.value.tree_drained
    assert stopped.value.pid == process.pid
