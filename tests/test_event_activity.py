from event_activity import EventActivity


def test_empty_activity():
    activity = EventActivity()

    counts, total, age = activity.snapshot(100.0)

    assert counts == (0,) * 60
    assert total == 0
    assert age is None


def test_multiple_events_same_second():
    activity = EventActivity()

    for now in (100.1, 100.2, 100.8):
        activity.record(now)

    counts, total, age = activity.snapshot(100.9)

    assert counts[-1] == 3
    assert total == 3
    assert age == 0


def test_activity_across_seconds():
    activity = EventActivity()

    activity.record(100.0)
    activity.record(102.0)
    activity.record(102.5)

    counts, total, age = activity.snapshot(103.0)

    assert counts[-4:] == (1, 0, 2, 0)
    assert total == 3
    assert age == 0


def test_window_expiration():
    activity = EventActivity()
    activity.record(100.0)

    assert activity.snapshot(159.0)[1] == 1
    assert activity.snapshot(160.0)[1] == 0
    assert activity.snapshot(160.0)[2] == 60


def test_ring_buffer_reuse():
    activity = EventActivity()

    activity.record(100.0)
    activity.record(100.5)
    activity.record(160.0)

    counts, total, age = activity.snapshot(160.0)

    assert len(counts) == 60
    assert counts[-1] == 1
    assert total == 1
    assert age == 0


def test_bounded_storage():
    activity = EventActivity()

    for second in range(10000):
        activity.record(float(second))

    counts, total, age = activity.snapshot(9999.0)

    assert len(activity._counts) == 60
    assert len(activity._timestamps) == 60
    assert counts == (1,) * 60
    assert total == 60
    assert age == 0


def test_activity_reset():
    activity = EventActivity()

    activity.record(100.0)
    activity.record(101.0)
    activity.reset()

    counts, total, age = activity.snapshot(102.0)

    assert counts == (0,) * 60
    assert total == 0
    assert age is None
