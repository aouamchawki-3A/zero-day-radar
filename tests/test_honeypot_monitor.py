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
def test_live_monitor(tmp_path):
    from queue import Queue
    from time import monotonic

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
        deadline = monotonic() + 5

        while not path.exists():
            assert monotonic() < deadline
            stop.wait(0.02)

        path.unlink()

        event = events.get(timeout=5)

        assert event["source"] == "python_honeypot"
        assert event["event"] == "delete"
        assert event["level"] == "HIGH"
        assert event["detail"] == str(path)
        assert not path.exists()

    finally:
        stop.set()
        worker.join(timeout=3)

    assert not worker.is_alive()
