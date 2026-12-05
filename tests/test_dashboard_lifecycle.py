import threading
from unittest.mock import Mock, patch
from dashboard import LiveSOCDashboard


def create_dashboard():
    app = LiveSOCDashboard.__new__(
        LiveSOCDashboard
    )
    app.process = None
    app.process_lock = threading.Lock()
    app.stop_event = threading.Event()
    app.core_path = "/tmp/test_radar_core"
    app.event_queue = Mock()
    return app


def test_core_exit_cleanup():
    app = create_dashboard()
    process = Mock()
    process.stdout = []
    process.wait.return_value = 0

    def check_event(event):
        if event[0] == "exit":
            assert app.process is None

    app.event_queue.put.side_effect = check_event

    with patch(
        "dashboard.subprocess.Popen",
        return_value=process
    ):
        app.run_core()

    app.event_queue.put.assert_called_with(
        ("exit", 0)
    )
    assert app.process is None


def test_core_start_failure():
    app = create_dashboard()

    with patch(
        "dashboard.subprocess.Popen",
        side_effect=OSError("Startup failed")
    ):
        app.run_core()

    assert app.process is None
    app.event_queue.put.assert_called_with(
        ("error", "Startup failed")
    )
def test_core_runtime_failure():
    from unittest.mock import MagicMock

    app = create_dashboard()
    process = MagicMock()

    process.stdout.__iter__.side_effect = OSError(
        "Read failed"
    )
    process.poll.side_effect = [None, 0]
    process.wait.return_value = 0

    with patch(
        "dashboard.subprocess.Popen",
        return_value=process
    ):
        app.run_core()

    process.terminate.assert_called_once()
    process.wait.assert_called_once_with(timeout=3)
    assert app.process is None
    app.event_queue.put.assert_called_with(
        ("error", "Read failed")
    )


def test_core_cleanup_failure():
    from unittest.mock import MagicMock

    app = create_dashboard()
    process = MagicMock()

    process.stdout.__iter__.side_effect = OSError(
        "Read failed"
    )
    process.poll.return_value = None
    process.terminate.side_effect = OSError(
        "Stop failed"
    )

    with patch(
        "dashboard.subprocess.Popen",
        return_value=process
    ):
        app.run_core()

    assert app.process is process

    kind, message = app.event_queue.put.call_args.args[0]

    assert kind == "error"
    assert "cleanup failed" in message


def test_restart_blocked():
    app = create_dashboard()
    app.is_running = False
    app.log = Mock()
    app.process = Mock()
    app.process.poll.return_value = None

    with patch("dashboard.threading.Thread") as worker:
        app.start_monitoring()

    worker.assert_not_called()
    app.log.assert_called_once_with(
        "Previous engine is still running.",
        "ERROR"
    )
    assert app.is_running is False


def test_core_force_kill():
    import subprocess
    from unittest.mock import MagicMock

    app = create_dashboard()
    process = MagicMock()

    process.stdout.__iter__.side_effect = OSError(
        "Read failed"
    )
    process.poll.side_effect = [None, 0]
    process.wait.side_effect = [
        subprocess.TimeoutExpired("radar_core", 3),
        0
    ]

    with patch(
        "dashboard.subprocess.Popen",
        return_value=process
    ):
        app.run_core()

    process.terminate.assert_called_once()
    process.kill.assert_called_once()
    assert process.wait.call_count == 2
    assert app.process is None
    app.event_queue.put.assert_called_with(
        ("error", "Read failed")
    )
