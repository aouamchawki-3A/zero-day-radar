"""Bounded event activity tracking using monotonic time."""


class EventActivity:
    WINDOW_SECONDS = 60

    def __init__(self):
        self.reset()

    def reset(self):
        self._counts = [0] * self.WINDOW_SECONDS
        self._timestamps = [None] * self.WINDOW_SECONDS
        self.last_event_at = None

    def record(self, now):
        second = int(now)
        index = second % self.WINDOW_SECONDS

        if self._timestamps[index] != second:
            self._timestamps[index] = second
            self._counts[index] = 0

        self._counts[index] += 1
        self.last_event_at = now

    def snapshot(self, now):
        current = int(now)
        counts = []

        for second in range(
            current - self.WINDOW_SECONDS + 1,
            current + 1
        ):
            index = second % self.WINDOW_SECONDS

            if self._timestamps[index] == second:
                counts.append(self._counts[index])
            else:
                counts.append(0)

        age = (
            None
            if self.last_event_at is None
            else max(0, int(now - self.last_event_at))
        )

        return tuple(counts), sum(counts), age
