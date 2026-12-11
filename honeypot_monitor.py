from soc_modules import ZeroDaySOCModules
from honeypot_events import HoneypotEventAdapter


def monitor_honeypot(
    path, stop_event, emit, interval=2.0, on_ready=None, on_health=None, on_heartbeat=None
):
    adapter = HoneypotEventAdapter(path)
    ready_reported = False
    previous_health = None

    while not stop_event.is_set():
        status = ZeroDaySOCModules.setup_honeypot(
            adapter.path
        )

        if stop_event.is_set():
            break

        event = adapter.update(status)

        if event is not None:
            emit(event)

        valid_check = (
            status in (
                "[OK] Honeypot initialized.",
                "[OK] Honeypot integrity verified."
            )
            or status in adapter.RULES
        )

        if (
            valid_check
            and not ready_reported
            and not stop_event.is_set()
        ):
            ready_reported = True

            if on_ready is not None:
                on_ready(status)

        if status in (
            "[OK] Honeypot initialized.",
            "[OK] Honeypot integrity verified."
        ):
            health = "READY"
        elif status in adapter.RULES:
            health = "THREAT DETECTED"
        else:
            health = "ERROR"

        if (
            health != previous_health
            and not stop_event.is_set()
        ):
            previous_health = health

            if on_health is not None:
                on_health(health)

        if stop_event.is_set():
            break

        if on_heartbeat is not None:
            on_heartbeat()

        if stop_event.wait(interval):
            break


def decoy_paths_overlap(first, second):
    from pathlib import Path

    first = Path(first)
    second = Path(second)

    if first.resolve() == second.resolve():
        return True

    try:
        return first.samefile(second)
    except FileNotFoundError:
        return False
