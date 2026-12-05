from soc_modules import ZeroDaySOCModules
from honeypot_events import HoneypotEventAdapter


def monitor_honeypot(
    path, stop_event, emit, interval=2.0
):
    adapter = HoneypotEventAdapter(path)

    while not stop_event.is_set():
        status = ZeroDaySOCModules.setup_honeypot(
            adapter.path
        )

        if stop_event.is_set():
            break

        event = adapter.update(status)

        if event is not None:
            emit(event)

        if stop_event.wait(interval):
            break
