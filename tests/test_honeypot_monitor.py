import threading
from unittest.mock import Mock, patch
from honeypot_monitor import monitor_honeypot


def test_monitor_deduplication():
    stop = Mock()
    stop.is_set.return_value = False
    stop.wait.side_effect = [False, False, True]
    emit = Mock()

    with patch(
        "honeypot_monitor.ZeroDaySOCModules.setup_honeypot",
        return_value="[ALERT] Honeypot file deleted."
    ):
        monitor_honeypot("/tmp/test.env", stop, emit)

    assert emit.call_count == 1
    assert emit.call_args.args[0]["event"] == "delete"


def test_monitor_recovery():
    stop = Mock()
    stop.is_set.return_value = False
    stop.wait.side_effect = [False, False, True]
    emit = Mock()

    with patch(
        "honeypot_monitor.ZeroDaySOCModules.setup_honeypot",
        side_effect=[
            "[ALERT] Honeypot file deleted.",
            "[OK] Honeypot integrity verified.",
            "[ALERT] Honeypot file deleted."
        ]
    ):
        monitor_honeypot("/tmp/test.env", stop, emit)

    assert emit.call_count == 2


def test_monitor_stopped():
    stop = threading.Event()
    stop.set()
    emit = Mock()

    with patch(
        "honeypot_monitor.ZeroDaySOCModules.setup_honeypot"
    ) as sensor:
        monitor_honeypot("/tmp/test.env", stop, emit)

    sensor.assert_not_called()
    emit.assert_not_called()
def test_live_monitor(tmp_path, monkeypatch):
    from queue import Queue
    from soc_modules import ZeroDaySOCModules

    ready = threading.Event()
    resume = threading.Event()
    real_setup = ZeroDaySOCModules.setup_honeypot

    def observed_setup(filename):
        status = real_setup(filename)

        if status.startswith("[OK]") and not ready.is_set():
            ready.set()
            if not resume.wait(5):
                raise TimeoutError("Test synchronization failed")

        return status

    monkeypatch.setattr(
        ZeroDaySOCModules,
        "setup_honeypot",
        staticmethod(observed_setup)
    )

    path = tmp_path / "canary.env"
    stop = threading.Event()
    events = Queue()

    worker = threading.Thread(
        target=monitor_honeypot,
        args=(str(path), stop, events.put, 0.05),
        daemon=True
    )

    worker.start()

    try:
        assert ready.wait(5), "Honeypot initialization timed out"
        assert path.exists()

        path.unlink()
        resume.set()

        event = events.get(timeout=5)

        assert event["source"] == "python_honeypot"
        assert event["event"] == "delete"
        assert event["level"] == "HIGH"
        assert event["detail"] == str(path)
        assert not path.exists()

    finally:
        stop.set()
        resume.set()
        worker.join(timeout=3)

    assert not worker.is_alive()


def test_decoy_paths_overlap(tmp_path):
    from honeypot_monitor import decoy_paths_overlap

    first = tmp_path / "first.env"
    second = tmp_path / "second.env"

    assert decoy_paths_overlap(first, first)
    assert not decoy_paths_overlap(first, second)


def test_decoy_symlink_overlap(tmp_path):
    from honeypot_monitor import decoy_paths_overlap

    first = tmp_path / "first.env"
    second = tmp_path / "second.env"

    first.touch()
    second.symlink_to(first)

    assert decoy_paths_overlap(first, second)


def test_decoy_hardlink_overlap(tmp_path):
    from honeypot_monitor import decoy_paths_overlap

    first = tmp_path / "first.env"
    second = tmp_path / "second.env"

    first.touch()
    second.hardlink_to(first)

    assert decoy_paths_overlap(first, second)


def test_state_invalid_event(tmp_path):
    from honeypot_events import HoneypotEventAdapter

    adapter = HoneypotEventAdapter(
        tmp_path / "decoy.env"
    )

    status = "[ALERT] Honeypot state invalid."
    event = adapter.update(status)

    assert event["source"] == "python_honeypot"
    assert event["event"] == "state_invalid"
    assert event["level"] == "HIGH"
    assert event["rule"] == "honeypot_integrity"

    assert adapter.update(status) is None


def check_sensor_readiness(tmp_path, statuses):
    from unittest.mock import Mock, patch

    stop = Mock()
    stop.is_set.return_value = False
    stop.wait.side_effect = [False, True]

    ready = []
    events = []

    with patch(
        "honeypot_monitor.ZeroDaySOCModules.setup_honeypot",
        side_effect=statuses
    ):
        monitor_honeypot(
            str(tmp_path / "decoy.env"),
            stop,
            events.append,
            interval=0.01,
            on_ready=ready.append
        )

    return ready, events


def test_sensor_ready_once(tmp_path):
    ready, events = check_sensor_readiness(
        tmp_path,
        [
            "[OK] Honeypot initialized.",
            "[OK] Honeypot integrity verified."
        ]
    )

    assert ready == ["[OK] Honeypot initialized."]
    assert not events


def test_sensor_access_error_not_ready(tmp_path):
    status = "[ALERT] Honeypot file access error."

    ready, events = check_sensor_readiness(
        tmp_path, [status, status]
    )

    assert not ready
    assert len(events) == 1
    assert events[0]["event"] == "monitor_error"


def test_sensor_ready_with_detected_threat(tmp_path):
    status = "[ALERT] Honeypot file deleted."

    ready, events = check_sensor_readiness(
        tmp_path, [status, status]
    )

    assert ready == [status]
    assert len(events) == 1
    assert events[0]["event"] == "delete"
    assert events[0]["level"] == "HIGH"


def test_sensor_health_transitions(tmp_path):
    from unittest.mock import Mock, patch

    ok = "[OK] Honeypot integrity verified."
    threat = "[ALERT] Honeypot file deleted."
    error = "[ALERT] Honeypot file access error."

    statuses = [
        ok, ok,
        threat, threat,
        error, error,
        ok, ok
    ]

    stop = Mock()
    stop.is_set.return_value = False
    stop.wait.side_effect = [False] * 7 + [True]

    health = []
    events = []

    with patch(
        "honeypot_monitor.ZeroDaySOCModules.setup_honeypot",
        side_effect=statuses
    ):
        monitor_honeypot(
            str(tmp_path / "decoy.env"),
            stop,
            events.append,
            interval=0.01,
            on_health=health.append
        )

    assert health == [
        "READY",
        "THREAT DETECTED",
        "ERROR",
        "READY"
    ]

    assert [e["event"] for e in events] == [
        "delete",
        "monitor_error"
    ]


def test_sensor_heartbeat_each_check(tmp_path):
    from unittest.mock import Mock, patch

    stop = Mock()
    stop.is_set.return_value = False
    stop.wait.side_effect = [False, False, True]

    heartbeat = Mock()

    with patch(
        "honeypot_monitor.ZeroDaySOCModules.setup_honeypot",
        side_effect=[
            "[OK] Honeypot integrity verified.",
            "[OK] Honeypot integrity verified.",
            "[ALERT] Honeypot file access error."
        ]
    ):
        monitor_honeypot(
            str(tmp_path / "decoy.env"),
            stop,
            Mock(),
            interval=0.01,
            on_heartbeat=heartbeat
        )

    assert heartbeat.call_count == 3


def test_sensor_heartbeat_stops(tmp_path):
    import threading
    from unittest.mock import Mock, patch

    stop = threading.Event()
    heartbeat = Mock()

    def interrupted_check(path):
        stop.set()
        return "[OK] Honeypot integrity verified."

    with patch(
        "honeypot_monitor.ZeroDaySOCModules.setup_honeypot",
        side_effect=interrupted_check
    ):
        monitor_honeypot(
            str(tmp_path / "decoy.env"),
            stop,
            Mock(),
            on_heartbeat=heartbeat
        )

    heartbeat.assert_not_called()


def test_sensor_heartbeat_on_check_crash(tmp_path):
    import threading
    import pytest
    from unittest.mock import Mock, patch

    heartbeat = Mock()
    stop = threading.Event()

    with patch(
        "honeypot_monitor.ZeroDaySOCModules.setup_honeypot",
        side_effect=RuntimeError("Simulated sensor crash")
    ):
        with pytest.raises(RuntimeError):
            monitor_honeypot(
                str(tmp_path / "decoy.env"),
                stop,
                Mock(),
                on_heartbeat=heartbeat
            )

    heartbeat.assert_not_called()


def test_sensor_heartbeat_blocked_check(tmp_path):
    import threading
    from unittest.mock import Mock, patch

    stop = threading.Event()
    entered = threading.Event()
    release = threading.Event()
    heartbeat = threading.Event()

    def blocked_check(path):
        entered.set()
        if not release.wait(5):
            raise TimeoutError("Simulated blocked check")
        return "[OK] Honeypot integrity verified."

    def on_heartbeat():
        heartbeat.set()
        stop.set()

    with patch(
        "honeypot_monitor.ZeroDaySOCModules.setup_honeypot",
        side_effect=blocked_check
    ):
        worker = threading.Thread(
            target=monitor_honeypot,
            args=(
                str(tmp_path / "decoy.env"),
                stop,
                Mock()
            ),
            kwargs={"on_heartbeat": on_heartbeat},
            daemon=True
        )

        worker.start()

        try:
            assert entered.wait(3)
            assert not heartbeat.is_set()

            release.set()
            assert heartbeat.wait(3)

        finally:
            stop.set()
            release.set()
            worker.join(timeout=5)

        assert not worker.is_alive()
