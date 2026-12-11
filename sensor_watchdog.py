import math


class SensorWatchdog:
    def __init__(self, started_at, timeout=10.0):
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Invalid watchdog timeout")

        self.started_at = started_at
        self.timeout = timeout
        self.last_heartbeat = started_at
        self.has_heartbeat = False

    def observe(self, timestamp, now):
        if not isinstance(timestamp, float):
            return False

        if not math.isfinite(timestamp):
            return False

        if not self.last_heartbeat <= timestamp <= now:
            return False

        self.last_heartbeat = timestamp
        self.has_heartbeat = True
        return True

    def expired(self, now):
        return now - self.last_heartbeat >= self.timeout
