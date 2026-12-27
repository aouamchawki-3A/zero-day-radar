"""Stateful passive network monitoring."""

import math
from dataclasses import dataclass
from typing import Callable

from .snapshot import (
    NetworkSnapshot,
    SnapshotChangedError,
    capture_network_snapshot,
)
from .detection_engine import (
    NetworkChanges,
    detect_network_changes,
)


@dataclass(frozen=True)
class PollResult:
    status: str
    snapshot: NetworkSnapshot | None = None
    changes: NetworkChanges | None = None
    reason: str = ""


class NetworkMonitor:

    def __init__(
        self,
        capture: Callable[[], NetworkSnapshot] = capture_network_snapshot,
    ):
        self._capture = capture
        self._previous: NetworkSnapshot | None = None

    @property
    def last_snapshot(self):
        return self._previous

    def poll(self) -> PollResult:

        try:
            current = self._capture()

        except SnapshotChangedError:
            return PollResult(
                "RETRY", reason="route_changed_during_capture"
            )

        except (OSError, ValueError):
            return PollResult(
                "ERROR", reason="network_read_failed"
            )

        if not isinstance(current, NetworkSnapshot):
            return PollResult(
                "ERROR", reason="invalid_snapshot"
            )

        if not math.isfinite(current.monotonic_time):
            return PollResult(
                "ERROR", reason="invalid_timestamp"
            )

        if self._previous is not None:
            if current.monotonic_time <= self._previous.monotonic_time:
                return PollResult(
                    "ERROR", reason="stale_snapshot"
                )

        changes = detect_network_changes(
            self._previous, current
        )

        self._previous = current

        return PollResult("READY", current, changes)
