from sensor_watchdog import SensorWatchdog


def test_startup_timeout():
    watchdog = SensorWatchdog(100.0)

    assert not watchdog.expired(109.0)
    assert watchdog.expired(110.0)


def test_heartbeat_extends_deadline():
    watchdog = SensorWatchdog(100.0)

    assert watchdog.observe(108.0, 108.0)
    assert not watchdog.expired(117.0)
    assert watchdog.expired(118.0)


def test_stale_heartbeat_rejected():
    watchdog = SensorWatchdog(100.0)

    assert watchdog.observe(108.0, 108.0)
    assert not watchdog.observe(105.0, 109.0)
    assert watchdog.expired(118.0)


def test_future_heartbeat_rejected():
    watchdog = SensorWatchdog(100.0)

    assert not watchdog.observe(200.0, 105.0)
    assert watchdog.expired(110.0)


def test_recovery_after_timeout():
    watchdog = SensorWatchdog(100.0)

    assert watchdog.expired(111.0)
    assert watchdog.observe(112.0, 112.0)
    assert not watchdog.expired(112.0)


def test_first_valid_heartbeat():
    watchdog = SensorWatchdog(100.0)

    assert not watchdog.has_heartbeat

    assert not watchdog.observe(99.0, 101.0)
    assert not watchdog.has_heartbeat

    assert not watchdog.observe(105.0, 102.0)
    assert not watchdog.has_heartbeat

    assert watchdog.observe(103.0, 103.0)
    assert watchdog.has_heartbeat
    assert not watchdog.expired(103.0)
