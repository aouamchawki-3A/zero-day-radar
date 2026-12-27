import pytest

from threading import Event, Thread
from types import SimpleNamespace

from python.network_radar import sensor_loop
from python.network_radar.monitor import PollResult
from python.network_radar.sensor_loop import run_network_monitor


def monitor_with(poll):
    return SimpleNamespace(poll=poll)


class ControlledStop:
    def __init__(self, cycles=1):
        self.cycles = cycles
        self.waits = []

    def is_set(self):
        return len(self.waits) >= self.cycles

    def wait(self, interval):
        self.waits.append(interval)
        return self.is_set()


@pytest.mark.parametrize("interval", [
    0, 0.01, -1, 61, float("nan"),
    float("inf"), True, "2", None,
])
def test_invalid_interval(interval):
    with pytest.raises(ValueError):
        run_network_monitor(Event(), lambda _: None, interval=interval)


def test_already_stopped():
    stop = Event()
    stop.set()
    calls = []
    run_network_monitor(
        stop, calls.append,
        monitor=monitor_with(lambda: pytest.fail("Unexpected poll"))
    )
    assert calls == []


def test_stop_during_poll():
    stop = Event()
    calls = []

    def poll():
        stop.set()
        return PollResult("READY")

    run_network_monitor(
        stop, calls.append,
        monitor=monitor_with(poll),
        on_heartbeat=calls.append,
    )
    assert calls == []


def test_stop_during_result():
    stop = Event()
    heartbeats = []

    run_network_monitor(
        stop, lambda _: stop.set(),
        monitor=monitor_with(lambda: PollResult("READY")),
        on_heartbeat=heartbeats.append,
    )
    assert heartbeats == []


@pytest.mark.parametrize("status", ["READY", "ERROR", "RETRY"])
def test_heartbeat_after_result(status):
    calls = []

    def poll():
        calls.append("poll")
        return PollResult(status)

    run_network_monitor(
        ControlledStop(),
        lambda _: calls.append("result"),
        monitor=monitor_with(poll),
        on_heartbeat=lambda _: calls.append("heartbeat"),
    )
    assert calls == ["poll", "result", "heartbeat"]


def test_repeated_cycles():
    stop = ControlledStop(3)
    results = []

    run_network_monitor(
        stop, results.append,
        monitor=monitor_with(lambda: PollResult("READY")),
        interval=2.0,
    )
    assert len(results) == 3
    assert stop.waits == [2.0, 2.0, 2.0]


def fail(*args):
    raise RuntimeError("unexpected failure")


def test_poll_exception():
    heartbeats = []
    with pytest.raises(RuntimeError):
        run_network_monitor(
            Event(), lambda _: None,
            monitor=monitor_with(fail),
            on_heartbeat=heartbeats.append,
        )
    assert heartbeats == []


def test_result_exception():
    heartbeats = []
    with pytest.raises(RuntimeError):
        run_network_monitor(
            Event(), fail,
            monitor=monitor_with(lambda: PollResult("READY")),
            on_heartbeat=heartbeats.append,
        )
    assert heartbeats == []


def test_heartbeat_exception():
    with pytest.raises(RuntimeError):
        run_network_monitor(
            Event(), lambda _: None,
            monitor=monitor_with(lambda: PollResult("READY")),
            on_heartbeat=fail,
        )


def test_stop_interrupts_wait():
    stop = Event()
    ready = Event()

    worker = Thread(
        target=run_network_monitor,
        args=(stop, lambda _: None),
        kwargs={
            "monitor": monitor_with(lambda: PollResult("READY")),
            "interval": 60.0,
            "on_heartbeat": lambda _: ready.set(),
        },
    )
    worker.start()

    try:
        assert ready.wait(2)
    finally:
        stop.set()
        worker.join(2)

    assert not worker.is_alive()


def test_default_monitor(monkeypatch):
    results = []
    monkeypatch.setattr(
        sensor_loop, "NetworkMonitor",
        lambda: monitor_with(lambda: PollResult("READY"))
    )
    run_network_monitor(ControlledStop(), results.append)
    assert len(results) == 1
