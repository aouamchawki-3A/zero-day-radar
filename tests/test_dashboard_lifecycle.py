import pytest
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
    app.get_core_trust_state = Mock(return_value=None)
    app.event_queue = Mock()
    app.python_watchdog = None
    app.python_watchdog_timed_out = False
    app.python_health_state = "STARTING"

    app.python_sensor_status = Mock()
    app.python_liveness_status = Mock()
    app.session_threat_level = "NO ALERTS"
    app.card_threat = Mock()
    app.python_readiness_status = Mock()
    app.card_status = Mock()
    app.status_badge = Mock()
    app.session_id = 0
    app.session_started_at = None
    app.session_elapsed_seconds = 0
    app.session_timer_label = Mock()
    from event_activity import EventActivity
    app.event_activity = EventActivity()
    app.activity_rendered_second = None
    app.activity_summary = Mock()
    app.activity_canvas = Mock()
    app.activity_canvas.winfo_width.return_value = 320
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
        if event[1] == "exit":
            assert app.process is None

    app.event_queue.put.side_effect = check_event

    with patch(
        "dashboard.subprocess.Popen",
        return_value=process
    ):
        app.run_core()

    app.event_queue.put.assert_called_with(
        (0, "exit", 0)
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
        (0, "error", "Startup failed")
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
        (0, "error", "Read failed")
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

    session_id, kind, message = app.event_queue.put.call_args.args[0]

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
        (0, "error", "Read failed")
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


def test_overlapping_decoy_blocks_start(tmp_path):
    app = create_dashboard()
    app.is_running = False
    app.log = Mock()
    app.core_path = Mock()
    app.core_path.is_file.return_value = True

    app.honeypot_path = tmp_path / "decoy.txt"
    app.get_core_decoy_path = Mock(
        return_value=app.honeypot_path
    )

    with patch("dashboard.os.access", return_value=True):
        with patch("dashboard.threading.Thread") as worker:
            app.start_monitoring()

    worker.assert_not_called()

    app.log.assert_called_once_with(
        "Honeypot paths overlap.",
        "ERROR"
    )

    assert app.is_running is False


def test_decoy_query_failure_blocks_start():
    app = create_dashboard()
    app.is_running = False
    app.log = Mock()
    app.core_path = Mock()
    app.core_path.is_file.return_value = True

    app.get_core_decoy_path = Mock(
        side_effect=OSError("Query failed")
    )

    with patch("dashboard.os.access", return_value=True):
        with patch("dashboard.threading.Thread") as worker:
            app.start_monitoring()

    worker.assert_not_called()

    app.log.assert_called_once_with(
        "Unable to validate honeypot paths.",
        "ERROR"
    )

    assert app.is_running is False


def test_start_passes_verified_decoy(tmp_path):
    app = create_dashboard()
    app.is_running = False
    app.log = Mock()
    app.core_path = Mock()
    app.core_path.is_file.return_value = True

    app.btn_start = Mock()
    app.btn_stop = Mock()
    app.status_badge = Mock()
    app.card_status = Mock()

    app.honeypot_path = tmp_path / "python.env"
    core_decoy = tmp_path / "core.txt"
    app.get_core_decoy_path = Mock(
        return_value=core_decoy
    )

    app.session_threat_level = "CRITICAL"

    with patch("dashboard.os.access", return_value=True):
        with patch("dashboard.threading.Thread") as worker:
            app.start_monitoring()

    worker.assert_called_once_with(
        target=app.run_core,
        args=(core_decoy, app.honeypot_path, 1),
        daemon=True
    )

    worker.return_value.start.assert_called_once()
    assert app.is_running is True
    assert app.session_threat_level == "NO ALERTS"
    app.card_threat.config.assert_called_once_with(text="NO ALERTS", fg="#94a3b8")


def test_core_uses_verified_decoy(tmp_path):
    app = create_dashboard()
    decoy = tmp_path / "core.txt"

    with patch(
        "dashboard.subprocess.Popen",
        side_effect=OSError("Test startup")
    ) as popen:
        app.run_core(decoy)

    popen.assert_called_once()

    assert popen.call_args.args[0] == [
        str(app.core_path),
        str(decoy)
    ]


def test_core_starts_honeypot(tmp_path):
    app = create_dashboard()
    decoy = tmp_path / "core.txt"
    honeypot = tmp_path / "python.env"

    process = Mock()
    process.stdout = []
    process.poll.return_value = 0
    process.wait.return_value = 0

    with patch(
        "dashboard.subprocess.Popen",
        return_value=process
    ):
        with patch(
            "dashboard.threading.Thread"
        ) as worker:
            app.run_core(decoy, honeypot)

    worker.assert_called_once_with(
        target=app.run_honeypot,
        args=(honeypot, app.honeypot_stop_event, 0),
        daemon=True
    )

    worker.return_value.start.assert_called_once()
    assert app.honeypot_stop_event.is_set()


def test_core_failure_blocks_honeypot_start(tmp_path):
    app = create_dashboard()

    with patch(
        "dashboard.subprocess.Popen",
        side_effect=OSError("Startup failed")
    ):
        with patch(
            "dashboard.threading.Thread"
        ) as worker:
            app.run_core(
                tmp_path / "core.txt",
                tmp_path / "python.env"
            )

    worker.assert_not_called()
    assert app.honeypot_stop_event.is_set()


def test_honeypot_thread_stops(tmp_path):
    import threading
    import queue

    app = create_dashboard()
    app.event_queue = queue.Queue()

    ready = threading.Event()
    stopped = threading.Event()

    def monitor(path, stop_event, emit, on_ready=None, on_health=None, on_heartbeat=None):
        ready.set()
        if stop_event.wait(3):
            stopped.set()

    process = Mock()
    process.stdout = []
    process.poll.return_value = None

    def wait_for_core(timeout=3):
        assert ready.wait(3)
        process.poll.return_value = 0
        return 0

    process.wait.side_effect = wait_for_core

    with patch("dashboard.monitor_honeypot", monitor):
        with patch("dashboard.subprocess.Popen",
                   return_value=process):
            app.run_core(
                tmp_path / "core.txt",
                tmp_path / "python.env"
            )

            app.honeypot_thread.join(timeout=3)

    assert ready.is_set()
    assert stopped.is_set()
    assert not app.honeypot_thread.is_alive()
    assert app.event_queue.get_nowait() == (0, "status", "RUNNING")
    assert app.event_queue.get_nowait() == (0, "exit", 0)


def test_honeypot_restart_safety(tmp_path):
    app = create_dashboard()
    app.is_running = False
    app.process = None
    app.core_thread = None
    app.honeypot_thread = Mock()
    app.honeypot_thread.is_alive.return_value = True

    app.log = Mock()
    app.core_path = Mock()
    app.core_path.is_file.return_value = True

    app.btn_start = Mock()
    app.btn_stop = Mock()
    app.status_badge = Mock()
    app.card_status = Mock()

    app.honeypot_path = tmp_path / "python.env"
    decoy = tmp_path / "core.txt"
    app.get_core_decoy_path = Mock(return_value=decoy)

    app.stop_event.set()
    app.honeypot_stop_event.set()

    with patch("dashboard.os.access", return_value=True):
        with patch("dashboard.threading.Thread") as worker:
            app.start_monitoring()

            worker.assert_not_called()
            assert app.is_running is False
            assert app.honeypot_stop_event.is_set()

            app.honeypot_thread.is_alive.return_value = False
            app.start_monitoring()

            worker.assert_called_once()
            worker.return_value.start.assert_called_once()

    assert app.is_running is True
    assert not app.stop_event.is_set()
    assert not app.honeypot_stop_event.is_set()


def test_honeypot_risk_integration(tmp_path):
    import queue
    from honeypot_events import HoneypotEventAdapter
    from python.risk_engine import RiskEngine

    app = create_dashboard()
    app.event_queue = queue.Queue()
    app.risk_engine = RiskEngine()
    app.total_events = 0
    app.high_alerts = 0
    app.log = Mock()
    app.update_kpi = Mock()
    app.root = Mock()

    path = tmp_path / "python.env"

    def monitor(path, stop_event, emit, on_ready=None, on_health=None, on_heartbeat=None):
        adapter = HoneypotEventAdapter(path)

        for _ in range(2):
            event = adapter.update(
                "[ALERT] Honeypot integrity violation."
            )
            if event is not None:
                emit(event)

    with patch("dashboard.monitor_honeypot", monitor):
        app.run_honeypot(path, app.honeypot_stop_event)

    app.process_queue()

    entity = "file:" + str(path)

    assert app.total_events == 1
    assert app.high_alerts == 1
    assert len(app.risk_engine.events) == 1
    assert app.risk_engine.entity_risk_scores[entity] == 50.0
    assert entity in app.risk_engine.alerted_entities
    assert "RISK CORRELATION ALERT" in app.log.call_args.args[0]
    app.update_kpi.assert_called_once()


def test_state_overlap_blocks_start(tmp_path):
    app = create_dashboard()
    app.is_running = False
    app.log = Mock()
    app.core_path = Mock()
    app.core_path.is_file.return_value = True

    app.honeypot_path = tmp_path / "decoy.env"
    app.get_core_decoy_path = Mock(
        return_value=tmp_path / "decoy.env.radar-state"
    )

    with patch("dashboard.os.access", return_value=True):
        with patch("dashboard.threading.Thread") as worker:
            app.start_monitoring()

    worker.assert_not_called()
    app.log.assert_called_once_with(
        "Honeypot paths overlap.",
        "ERROR"
    )
    assert app.is_running is False


def test_state_link_overlap_blocks_start(tmp_path):
    for kind in ("symlink", "hardlink"):
        for target in ("core", "python"):
            folder = tmp_path / f"{kind}-{target}"
            folder.mkdir()

            decoy = folder / "python.env"
            core = folder / "core.env"
            state = folder / "python.env.radar-state"

            linked = core if target == "core" else decoy
            linked.touch()

            if kind == "symlink":
                state.symlink_to(linked)
            else:
                state.hardlink_to(linked)

            app = create_dashboard()
            app.is_running = False
            app.log = Mock()
            app.core_path = Mock()
            app.core_path.is_file.return_value = True
            app.honeypot_path = decoy
            app.get_core_decoy_path = Mock(return_value=core)

            with patch("dashboard.os.access", return_value=True):
                with patch("dashboard.threading.Thread") as worker:
                    app.start_monitoring()

            worker.assert_not_called()
            app.log.assert_called_once_with(
                "Honeypot paths overlap.",
                "ERROR"
            )
            assert app.is_running is False


def test_stale_session_events_ignored():
    from queue import Queue

    app = create_dashboard()
    app.session_id = 2
    app.is_running = True
    app.event_queue = Queue()

    app.root = Mock()
    app.log = Mock()
    app.process_output = Mock()
    app.btn_start = Mock()
    app.btn_stop = Mock()
    app.status_badge = Mock()
    app.card_status = Mock()

    app.event_queue.put((1, "output", "old event"))
    app.event_queue.put((1, "status", "RUNNING"))
    app.event_queue.put((1, "exit", 0))
    app.event_queue.put((1, "error", "old error"))
    app.event_queue.put((2, "output", "current event"))

    app.process_queue()

    assert app.is_running is True
    app.process_output.assert_called_once_with(
        "current event"
    )

    app.log.assert_not_called()
    app.btn_start.config.assert_not_called()
    app.btn_stop.config.assert_not_called()
    app.status_badge.config.assert_not_called()
    app.card_status.config.assert_not_called()

    assert app.event_queue.empty()


def test_core_retains_session_id(tmp_path):
    from queue import Queue

    app = create_dashboard()
    app.session_id = 7
    app.event_queue = Queue()

    decoy = tmp_path / "core.txt"
    honeypot = tmp_path / "python.env"

    process = Mock()
    process.stdout = ["test output"]
    process.poll.return_value = 0
    process.wait.return_value = 0

    def launch(*args, **kwargs):
        app.session_id = 8
        return process

    with patch("dashboard.subprocess.Popen", side_effect=launch):
        with patch("dashboard.threading.Thread") as worker:
            worker.return_value.is_alive.return_value = False
            app.run_core(decoy, honeypot, 7)

    worker.assert_called_once_with(
        target=app.run_honeypot,
        args=(honeypot, app.honeypot_stop_event, 7),
        daemon=True
    )

    assert app.event_queue.get_nowait() == (7, "status", "RUNNING")
    assert app.event_queue.get_nowait() == (7, "output", "test output")
    assert app.event_queue.get_nowait() == (7, "exit", 0)
    assert app.event_queue.empty()


def test_python_retains_session_id(tmp_path):
    import json
    from queue import Queue

    app = create_dashboard()
    app.session_id = 7
    app.event_queue = Queue()

    event = {"source": "python_honeypot", "event": "delete"}

    def monitor(path, stop_event, emit, on_ready=None, on_health=None, on_heartbeat=None):
        app.session_id = 8
        emit(event)
        raise RuntimeError("Test sensor failure")

    with patch("dashboard.monitor_honeypot", monitor):
        app.run_honeypot(
            tmp_path / "python.env",
            app.honeypot_stop_event,
            7
        )

    sid, kind, payload = app.event_queue.get_nowait()

    assert sid == 7
    assert kind == "output"
    assert json.loads(payload) == event

    sid, kind, payload = app.event_queue.get_nowait()

    assert sid == 7
    assert kind == "output"
    assert json.loads(payload)["event"] == "monitor_error"
    assert app.event_queue.get_nowait() == (
        7, "python_health", "ERROR"
    )
    assert app.event_queue.empty()


def test_python_readiness_session_event(tmp_path):
    from queue import Queue

    app = create_dashboard()
    app.session_id = 7
    app.event_queue = Queue()

    status = "[OK] Honeypot initialized."

    def monitor(path, stop, emit, on_ready=None, on_health=None, on_heartbeat=None):
        app.session_id = 8

        if on_ready is not None:
            on_ready(status)

    with patch("dashboard.monitor_honeypot", monitor):
        app.run_honeypot(
            tmp_path / "python.env",
            app.honeypot_stop_event,
            7
        )

    assert not app.event_queue.empty()

    assert app.event_queue.get_nowait() == (
        7, "python_ready", status
    )

    assert app.event_queue.empty()


def test_python_indicator_readiness():
    from queue import Queue

    for status, expected in (
        ("[OK] Honeypot initialized.", "READY (first check)"),
        ("[ALERT] Honeypot file deleted.", "THREAT DETECTED"),
    ):
        app = create_dashboard()
        app.session_id = 2
        app.is_running = True
        app.root = Mock()
        app.log = Mock()
        app.python_sensor_status = Mock()
        app.event_queue = Queue()

        app.event_queue.put((2, "python_ready", status))
        app.process_queue()

        assert app.python_sensor_status.config.call_args.kwargs[
            "text"
        ] == "PYTHON SENSOR\n" + expected


def test_python_indicator_ignores_stale():
    from queue import Queue

    app = create_dashboard()
    app.session_id = 2
    app.is_running = True
    app.root = Mock()
    app.python_sensor_status = Mock()
    app.event_queue = Queue()

    app.event_queue.put(
        (1, "python_ready", "[OK] Honeypot initialized.")
    )

    app.process_queue()
    app.python_sensor_status.config.assert_not_called()


def test_python_indicator_ignores_after_stop():
    from queue import Queue

    app = create_dashboard()
    app.session_id = 2
    app.is_running = True
    app.root = Mock()
    app.python_sensor_status = Mock()
    app.event_queue = Queue()
    app.honeypot_stop_event.set()

    app.event_queue.put(
        (2, "python_ready", "[OK] Honeypot initialized.")
    )

    app.process_queue()
    app.python_sensor_status.config.assert_not_called()


def test_python_health_session_event(tmp_path):
    from queue import Queue

    app = create_dashboard()
    app.session_id = 7
    app.event_queue = Queue()

    def monitor(path, stop, emit,
                on_ready=None, on_health=None, on_heartbeat=None):
        app.session_id = 8

        if on_health is not None:
            on_health("READY")
            on_health("ERROR")

    with patch("dashboard.monitor_honeypot", monitor):
        app.run_honeypot(
            tmp_path / "python.env",
            app.honeypot_stop_event,
            7
        )

    assert app.event_queue.get_nowait() == (
        7, "python_health", "READY"
    )
    assert app.event_queue.get_nowait() == (
        7, "python_health", "ERROR"
    )
    assert app.event_queue.empty()


def test_python_health_indicator():
    from queue import Queue

    app = create_dashboard()
    app.session_id = 2
    app.is_running = True
    app.root = Mock()
    app.log = Mock()
    app.event_queue = Queue()

    states = [
        "READY",
        "THREAT DETECTED",
        "ERROR",
        "READY"
    ]

    for state in states:
        app.event_queue.put(
            (2, "python_health", state)
        )

    app.event_queue.put(
        (1, "python_health", "ERROR")
    )

    app.process_queue()

    assert [
        call.kwargs["text"]
        for call in app.python_sensor_status.config.call_args_list
    ] == [
        "PYTHON SENSOR\n" + state
        for state in states
    ]

    app.python_sensor_status.reset_mock()
    app.honeypot_stop_event.set()

    app.event_queue.put(
        (2, "python_health", "ERROR")
    )

    app.process_queue()
    app.python_sensor_status.config.assert_not_called()


def test_python_health_on_sensor_crash(tmp_path):
    from queue import Queue
    import json

    app = create_dashboard()
    app.session_id = 3
    app.event_queue = Queue()

    def crashing_monitor(path, stop, emit,
                         on_ready=None, on_health=None, on_heartbeat=None):
        on_health("READY")
        raise RuntimeError("Simulated sensor crash")

    with patch(
        "dashboard.monitor_honeypot",
        crashing_monitor
    ):
        app.run_honeypot(
            tmp_path / "python.env",
            app.honeypot_stop_event,
            3
        )

    events = []

    while not app.event_queue.empty():
        events.append(app.event_queue.get_nowait())

    assert events[0] == (3, "python_health", "READY")

    assert any(
        sid == 3
        and kind == "output"
        and json.loads(payload)["event"] == "monitor_error"
        for sid, kind, payload in events
    )

    assert (3, "python_health", "ERROR") in events


def test_python_heartbeat_session_event(tmp_path):
    from queue import Queue

    app = create_dashboard()
    app.session_id = 7
    app.event_queue = Queue()

    def monitor(path, stop, emit,
                on_ready=None,
                on_health=None,
                on_heartbeat=None):

        app.session_id = 8

        if on_heartbeat is not None:
            on_heartbeat()

            stop.set()
            on_heartbeat()

    with patch("dashboard.monitor_honeypot", monitor):
        app.run_honeypot(
            tmp_path / "python.env",
            app.honeypot_stop_event,
            7
        )

    assert not app.event_queue.empty()

    sid, kind, timestamp = app.event_queue.get_nowait()

    assert sid == 7
    assert kind == "python_heartbeat"
    assert isinstance(timestamp, float)
    assert app.event_queue.empty()


def create_watchdog_dashboard():
    from queue import Queue
    from sensor_watchdog import SensorWatchdog

    app = create_dashboard()
    app.session_id = 2
    app.is_running = True
    app.root = Mock()
    app.log = Mock()
    app.event_queue = Queue()

    app.python_watchdog = SensorWatchdog(100.0)
    app.python_watchdog_timed_out = False
    app.python_health_state = "STARTING"

    return app


def test_watchdog_timeout_once():
    app = create_watchdog_dashboard()

    with patch("dashboard.time.monotonic",
               return_value=109.0):
        app.process_queue()

    app.python_sensor_status.config.assert_not_called()

    with patch("dashboard.time.monotonic",
               return_value=110.0):
        app.process_queue()
        app.process_queue()

    app.python_sensor_status.config.assert_called_once()

    assert app.python_sensor_status.config.call_args.kwargs[
        "text"
    ] == "PYTHON SENSOR\nUNRESPONSIVE"

    assert app.python_watchdog_timed_out
    app.log.assert_called_once()


def test_watchdog_recovers_without_hiding_threat():
    app = create_watchdog_dashboard()

    app.event_queue.put(
        (2, "python_health", "THREAT DETECTED")
    )

    with patch("dashboard.time.monotonic",
               return_value=101.0):
        app.process_queue()

    with patch("dashboard.time.monotonic",
               return_value=111.0):
        app.process_queue()

    assert app.python_watchdog_timed_out

    app.python_sensor_status.reset_mock()

    app.event_queue.put(
        (1, "python_heartbeat", 113.0)
    )
    app.event_queue.put(
        (2, "python_heartbeat", 101.0)
    )

    with patch("dashboard.time.monotonic",
               return_value=113.0):
        app.process_queue()

    assert app.python_watchdog_timed_out
    app.python_sensor_status.config.assert_not_called()

    app.event_queue.put(
        (2, "python_heartbeat", 114.0)
    )

    with patch("dashboard.time.monotonic",
               return_value=114.0):
        app.process_queue()

    assert not app.python_watchdog_timed_out

    assert app.python_sensor_status.config.call_args.kwargs[
        "text"
    ] == "PYTHON SENSOR\nTHREAT DETECTED"


def test_watchdog_ignores_after_stop():
    app = create_watchdog_dashboard()
    app.honeypot_stop_event.set()

    with patch("dashboard.time.monotonic",
               return_value=120.0):
        app.process_queue()

    assert not app.python_watchdog_timed_out
    app.python_sensor_status.config.assert_not_called()
    app.log.assert_not_called()


def test_core_joins_sensor_before_exit(tmp_path):
    app = create_dashboard()

    process = Mock()
    process.stdout = []
    process.poll.return_value = 0
    process.wait.return_value = 0

    sensor = Mock()
    sensor.is_alive.return_value = False

    def verify_join(*args, **kwargs):
        assert app.honeypot_stop_event.is_set()

    sensor.join.side_effect = verify_join

    def verify_terminal(event):
        if event[1] == "exit":
            sensor.join.assert_called_once()

    app.event_queue.put.side_effect = verify_terminal

    with patch(
        "dashboard.subprocess.Popen",
        return_value=process
    ):
        with patch(
            "dashboard.threading.Thread",
            return_value=sensor
        ):
            app.run_core(
                tmp_path / "core.txt",
                tmp_path / "python.env"
            )

    sensor.join.assert_called_once()


def test_sensor_shutdown_timeout(tmp_path):
    app = create_dashboard()

    process = Mock()
    process.stdout = []
    process.poll.return_value = 0
    process.wait.return_value = 0

    sensor = Mock()
    sensor.is_alive.return_value = True

    with patch(
        "dashboard.subprocess.Popen",
        return_value=process
    ):
        with patch(
            "dashboard.threading.Thread",
            return_value=sensor
        ):
            app.run_core(
                tmp_path / "core.txt",
                tmp_path / "python.env"
            )

    sensor.join.assert_called_once_with(timeout=3)

    assert app.honeypot_stop_event.is_set()

    app.event_queue.put.assert_called_with(
        (app.session_id, "error",
         "Python sensor shutdown timeout.")
    )


def test_close_waits_for_threads():
    app = create_dashboard()
    app.root = Mock()
    app.log = Mock()

    app.core_thread = Mock()
    app.core_thread.is_alive.return_value = True

    app.honeypot_thread = Mock()
    app.honeypot_thread.is_alive.return_value = True

    app.on_close()

    assert app.stop_event.is_set()
    assert app.honeypot_stop_event.is_set()
    app.root.destroy.assert_not_called()
    app.root.after.assert_called_once()

    callback = app.root.after.call_args.args[1]

    app.core_thread.is_alive.return_value = False
    callback()

    app.root.destroy.assert_not_called()

    app.honeypot_thread.is_alive.return_value = False
    callback()

    app.root.destroy.assert_called_once()


def test_close_waits_for_core_process():
    app = create_dashboard()
    app.root = Mock()
    app.log = Mock()

    app.process = Mock()
    app.process.poll.return_value = None

    app.on_close()

    app.process.terminate.assert_called_once()
    app.root.destroy.assert_not_called()
    app.root.after.assert_called_once()

    callback = app.root.after.call_args.args[1]

    app.process.poll.return_value = 0
    callback()

    app.root.destroy.assert_called_once()


def test_close_timeout_escalation():
    app = create_dashboard()
    app.root = Mock()
    app.log = Mock()

    app.core_thread = Mock()
    app.core_thread.is_alive.return_value = True

    process = Mock()
    process.poll.return_value = None
    app.process = process

    with patch("dashboard.time.monotonic", return_value=100.0):
        app.on_close()

    process.terminate.assert_called_once()
    process.kill.assert_not_called()

    with patch("dashboard.time.monotonic", return_value=103.0):
        app.check_shutdown()
        app.check_shutdown()

    process.kill.assert_called_once()

    with patch("dashboard.time.monotonic", return_value=110.0):
        app.check_shutdown()
        app.check_shutdown()

    app.log.assert_called_once_with(
        "Application shutdown timeout; resources still active.",
        "ERROR"
    )

    app.root.destroy.assert_not_called()

    process.poll.return_value = 0
    app.core_thread.is_alive.return_value = False

    app.check_shutdown()

    app.root.destroy.assert_called_once()


def test_close_blocks_duplicate_and_restart():
    app = create_dashboard()
    app.root = Mock()
    app.log = Mock()

    app.process = Mock()
    app.process.poll.return_value = None

    app.on_close()
    app.on_close()

    with patch("dashboard.threading.Thread") as worker:
        app.start_monitoring()

    worker.assert_not_called()
    app.process.terminate.assert_called_once()
    app.root.after.assert_called_once()
    app.root.destroy.assert_not_called()


def test_core_abnormal_exit_indicator():
    from queue import Queue

    for requested, code in (
        (False, 1),
        (True, 1),
        (False, -15),
        (True, -9)
    ):
        app = create_dashboard()
        app.session_id = 2
        app.is_running = True
        app.root = Mock()
        app.log = Mock()
        app.btn_start = Mock()
        app.btn_stop = Mock()
        app.status_badge = Mock()
        app.card_status = Mock()
        app.python_sensor_status = Mock()
        app.event_queue = Queue()

        if requested:
            app.stop_event.set()

        app.event_queue.put((2, "exit", code))
        app.process_queue()

        assert not app.is_running
        assert app.card_status.config.call_args.kwargs[
            "text"
        ] == "ERROR"

        assert app.status_badge.config.call_args.kwargs[
            "text"
        ] == "● ERROR"

        assert app.log.call_args.args[1] == "ERROR"


def test_core_normal_exit_indicator():
    from queue import Queue

    for code in (0, -15):
        app = create_dashboard()
        app.session_id = 2
        app.is_running = True
        app.root = Mock()
        app.log = Mock()
        app.btn_start = Mock()
        app.btn_stop = Mock()
        app.status_badge = Mock()
        app.card_status = Mock()
        app.python_sensor_status = Mock()
        app.event_queue = Queue()
        app.stop_event.set()

        app.event_queue.put((2, "exit", code))
        app.process_queue()

        assert not app.is_running
        assert app.card_status.config.call_args.kwargs[
            "text"
        ] == "STOPPED"

        app.log.assert_called_once_with(
            "Monitoring stopped.", "WARNING"
        )


@pytest.mark.parametrize("overlap", ["core", "python", "state"])
def test_core_trust_overlap_blocks_start(tmp_path, overlap):
    app = create_dashboard()
    app.is_running = False
    app.log = Mock()
    app.core_path = Mock()
    app.core_path.is_file.return_value = True
    app.honeypot_path = tmp_path / "python.env"
    app.get_core_decoy_path = Mock(return_value=tmp_path / "core.txt")
    app.get_core_trust_state = Mock(return_value=app.honeypot_path)

    with patch("dashboard.os.access", return_value=True):
        with patch("dashboard.threading.Thread") as worker:
            app.start_monitoring()

    worker.assert_not_called()
    assert not app.is_running
    app.log.assert_called_once_with("Honeypot paths overlap.", "ERROR")


def test_python_liveness_transitions():
    app = create_watchdog_dashboard()

    with patch("dashboard.time.monotonic") as clock:
        clock.return_value = 101.0
        app.process_queue()
        assert app._python_liveness_state == "WAITING"

        clock.return_value = 102.0
        app.event_queue.put((2, "python_heartbeat", 102.0))
        app.process_queue()
        assert app._python_liveness_state == "RESPONSIVE"

        clock.return_value = 112.0
        app.process_queue()
        assert app._python_liveness_state == "UNRESPONSIVE"

        clock.return_value = 113.0
        app.event_queue.put((2, "python_heartbeat", 113.0))
        app.process_queue()
        assert app._python_liveness_state == "RESPONSIVE"

        app.stop_event.set()
        app.process_queue()
        assert app._python_liveness_state == "INACTIVE"


def test_python_readiness_transitions():
    app = create_watchdog_dashboard()

    assert app.get_python_readiness(101.0) == "STARTING"

    app.python_health_state = "READY"
    assert app.get_python_readiness(101.0) == "STARTING"

    assert app.python_watchdog.observe(102.0, 102.0)
    assert app.get_python_readiness(102.0) == "READY"

    app.python_health_state = "THREAT DETECTED"
    assert app.get_python_readiness(103.0) == "DEGRADED"

    app.python_health_state = "ERROR"
    assert app.get_python_readiness(104.0) == "ERROR"

    app.python_health_state = "READY"
    assert app.get_python_readiness(112.0) == "NOT READY"

    assert app.python_watchdog.observe(113.0, 113.0)
    assert app.get_python_readiness(113.0) == "READY"

    app.stop_event.set()
    assert app.get_python_readiness(114.0) == "OFFLINE"


def test_python_sensor_indicators_integration():
    app = create_watchdog_dashboard()

    with patch("dashboard.time.monotonic") as clock:
        clock.return_value = 101.0
        app.process_queue()
        assert app._python_liveness_state == "WAITING"
        assert app._python_readiness_state == "STARTING"

        clock.return_value = 102.0
        app.event_queue.put((2, "python_health", "READY"))
        app.event_queue.put((2, "python_heartbeat", 102.0))
        app.process_queue()
        assert app._python_liveness_state == "RESPONSIVE"
        assert app._python_readiness_state == "READY"

        app.event_queue.put((2, "python_health", "THREAT DETECTED"))
        app.process_queue()
        assert app._python_liveness_state == "RESPONSIVE"
        assert app._python_readiness_state == "DEGRADED"

        app.event_queue.put((2, "python_health", "ERROR"))
        app.process_queue()
        assert app._python_liveness_state == "RESPONSIVE"
        assert app._python_readiness_state == "ERROR"

        clock.return_value = 112.0
        app.process_queue()
        assert app._python_liveness_state == "UNRESPONSIVE"
        assert app._python_readiness_state == "NOT READY"

        clock.return_value = 113.0
        app.event_queue.put((2, "python_heartbeat", 113.0))
        app.process_queue()
        assert app._python_liveness_state == "RESPONSIVE"
        assert app._python_readiness_state == "ERROR"

        app.stop_event.set()
        app.process_queue()
        assert app._python_liveness_state == "INACTIVE"
        assert app._python_readiness_state == "OFFLINE"

def test_session_timer_reset():
    app = create_dashboard()
    app.session_started_at = 100.0
    app.session_elapsed_seconds = 25

    app.reset_session_timer()

    assert app.session_started_at is None
    assert app.session_elapsed_seconds == 0
    app.session_timer_label.config.assert_called_once_with(
        text="SESSION 00:00:00"
    )


def test_session_timer_update():
    app = create_dashboard()

    with patch("dashboard.time.monotonic",
               return_value=100.0):
        app.start_session_timer()

    with patch("dashboard.time.monotonic",
               return_value=3761.5):
        app.update_session_timer()
        app.update_session_timer()

    assert app.session_elapsed_seconds == 3661
    app.session_timer_label.config.assert_called_once_with(
        text="SESSION 01:01:01"
    )


def test_session_timer_duplicate_start():
    app = create_dashboard()

    with patch("dashboard.time.monotonic",
               return_value=100.0):
        app.start_session_timer()

    with patch("dashboard.time.monotonic",
               return_value=105.0):
        app.start_session_timer()

    assert app.session_started_at == 100.0


def test_session_timer_stop():
    app = create_dashboard()

    with patch("dashboard.time.monotonic",
               return_value=100.0):
        app.start_session_timer()

    with patch("dashboard.time.monotonic",
               return_value=125.0):
        app.stop_session_timer()

    with patch("dashboard.time.monotonic",
               return_value=200.0):
        app.update_session_timer()

    assert app.session_started_at is None
    assert app.session_elapsed_seconds == 25
    app.session_timer_label.config.assert_called_once_with(
        text="SESSION 00:00:25"
    )


def test_session_timer_lifecycle():
    from queue import Queue

    for event_type, payload in (
        ("exit", 0),
        ("error", "Test error")
    ):
        app = create_dashboard()
        app.session_id = 2
        app.is_running = True
        app.root = Mock()
        app.log = Mock()
        app.btn_start = Mock()
        app.btn_stop = Mock()
        app.event_queue = Queue()

        app.event_queue.put((2, "status", "RUNNING"))

        with patch("dashboard.time.monotonic",
                   return_value=100.0):
            app.process_queue()

        assert app.session_started_at == 100.0

        app.event_queue.put((1, "exit", 0))

        with patch("dashboard.time.monotonic",
                   return_value=105.0):
            app.process_queue()

        assert app.session_started_at == 100.0
        assert app.session_elapsed_seconds == 5

        app.event_queue.put((2, event_type, payload))

        with patch("dashboard.time.monotonic",
                   return_value=109.0):
            app.process_queue()

        assert app.session_started_at is None
        assert app.session_elapsed_seconds == 9
        assert not app.is_running


def test_shutdown_during_threat_analysis():
    import queue
    import tkinter as tk

    from threat_analysis_window import ThreatAnalysisWindow
    from python.threat_analysis.analysis_service import (
        analyze_threat
    )

    app = create_dashboard()
    app.root = Mock()

    window = ThreatAnalysisWindow.__new__(
        ThreatAnalysisWindow
    )

    window.busy = True
    window.poll_id = "after#123"
    window.after_cancel = Mock()
    window.winfo_exists = Mock(return_value=True)
    window.render_result = Mock()
    window.results = queue.Queue(maxsize=1)

    app.threat_analysis_window = window

    ready = threading.Event()
    release = threading.Event()

    def blocked_analysis(kind, raw):
        ready.set()
        if not release.wait(5):
            raise RuntimeError("Test worker timeout")
        return analyze_threat(kind, raw)

    worker = threading.Thread(
        target=window.run_analysis,
        args=(
            window.results,
            "url",
            "https://example.test"
        ),
        daemon=True
    )

    window.worker = worker

    with patch(
        "threat_analysis_window.analyze_threat",
        side_effect=blocked_analysis
    ):
        worker.start()

        try:
            assert ready.wait(3)

            with patch.object(
                tk.Toplevel, "destroy"
            ) as destroy:
                app.on_close()

                destroy.assert_called_once()

            assert worker.is_alive()
            assert app.closing
            assert app.threat_analysis_window is None
            assert window.poll_id is None

            window.after_cancel.assert_called_once_with(
                "after#123"
            )

            app.root.destroy.assert_called_once()

        finally:
            release.set()
            worker.join(timeout=3)

    assert not worker.is_alive()
    assert not window.results.empty()
    window.render_result.assert_not_called()
