"""Cooperative network sensor polling loop."""

import time
from threading import Event
from typing import Callable

from .monitor import NetworkMonitor, PollResult


def run_network_monitor(
    stop_event: Event,
    on_result: Callable[[PollResult], None],
    *,
    monitor: NetworkMonitor | None = None,
    interval: float = 2.0,
    on_heartbeat: Callable[[float], None] | None = None,
) -> None:

    if (
        isinstance(interval, bool)
        or not isinstance(interval, (int, float))
        or not 0.1 <= interval <= 60.0
    ):
        raise ValueError("Invalid polling interval")

    if monitor is None:
        monitor = NetworkMonitor()

    while not stop_event.is_set():

        result = monitor.poll()

        if stop_event.is_set():
            break

        on_result(result)

        if stop_event.is_set():
            break

        if on_heartbeat is not None:
            on_heartbeat(time.monotonic())

        if stop_event.wait(interval):
            break
