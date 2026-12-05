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
    app.core_thread = None
    app.honeypot_thread = None
    app.honeypot_stop_event = threading.Event()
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
def test_active_thread_blocks_restart():
    for name in ("core_thread", "honeypot_thread"):
        app = create_dashboard()
        app.is_running = False
        app.log = Mock()

        worker = Mock()
        worker.is_alive.return_value = True
        setattr(app, name, worker)

        with patch("dashboard.threading.Thread") as new_worker:
            app.start_monitoring()

        new_worker.assert_not_called()
        app.log.assert_called_once_with(
            "Previous monitoring thread is still active.",
            "ERROR"
        )

        assert app.is_running is False


def test_stop_honeypot_signal():
    app = create_dashboard()
    app.is_running = True
    app.log = Mock()
    app.btn_stop = Mock()

    app.stop_monitoring()

    assert app.honeypot_stop_event.is_set()
    assert app.stop_event.is_set()


def test_close_honeypot_signal():
    app = create_dashboard()
    app.root = Mock()

    app.on_close()

    assert app.honeypot_stop_event.is_set()
    assert app.stop_event.is_set()
    app.root.destroy.assert_called_once()


def test_core_failure_stops_honeypot():
    app = create_dashboard()

    with patch(
        "dashboard.subprocess.Popen",
        side_effect=OSError("Startup failed")
    ):
        app.run_core()

    assert app.honeypot_stop_event.is_set()
