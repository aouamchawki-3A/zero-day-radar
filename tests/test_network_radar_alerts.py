from python.network_radar.radar_alerts import (
    RadarAlertTracker,
    RADAR_ALERT_TTL,
    MAX_RADAR_ALERTS,
)


def event(ip="192.0.2.1", interface="eth0"):
    return {
        "source": "network_radar",
        "event": "mac_changed",
        "level": "MEDIUM",
        "detail": f"{interface}/{ip}",
    }


def test_alert_recording():
    tracker = RadarAlertTracker()
    tracker.observe((event(),), 10.0)

    alert = tracker.active(10.0)[("eth0", "192.0.2.1")]

    assert alert.kind == "mac_changed"
    assert alert.level == "MEDIUM"


def test_alert_expiration():
    tracker = RadarAlertTracker()
    tracker.observe((event(),), 0.0)

    assert tracker.active(RADAR_ALERT_TTL - 1)
    assert tracker.active(RADAR_ALERT_TTL) == {}


def test_alert_refresh():
    tracker = RadarAlertTracker()
    tracker.observe((event(),), 0.0)
    tracker.observe((event(),), 30.0)

    assert len(tracker.active(60.0)) == 1
    assert tracker.active(90.0) == {}


def test_invalid_events_ignored():
    tracker = RadarAlertTracker()

    tracker.observe((
        {},
        event(ip="invalid"),
        dict(event(), source="other"),
        dict(event(), event="unknown"),
        dict(event(), level="UNKNOWN"),
        None,
    ), 1.0)

    assert tracker.active(1.0) == {}


def test_interface_identity():
    tracker = RadarAlertTracker()

    tracker.observe((
        event(interface="eth0"),
        event(interface="wlan0"),
    ), 1.0)

    assert len(tracker.active(1.0)) == 2


def test_bounded_alerts():
    tracker = RadarAlertTracker()

    events = tuple(
        event(ip=f"192.0.{i // 256}.{i % 256}")
        for i in range(1, MAX_RADAR_ALERTS + 2)
    )

    tracker.observe(events, 1.0)

    assert len(tracker.active(1.0)) == MAX_RADAR_ALERTS
    assert ("eth0", "192.0.0.1") not in tracker.active(1.0)


def test_clear_alerts():
    tracker = RadarAlertTracker()
    tracker.observe((event(),), 1.0)

    tracker.clear()

    assert tracker.active(1.0) == {}


def test_apply_alert_to_matching_device():
    from python.network_radar.radar_view import RadarNode, RadarView
    from python.network_radar.radar_alerts import apply_radar_alerts

    original = RadarView((
        RadarNode("192.0.2.1", "eth0"),
        RadarNode("192.0.2.1", "wlan0"),
    ))

    tracker = RadarAlertTracker()
    tracker.observe((event(),), 1.0)

    marked = apply_radar_alerts(
        original, tracker.active(1.0)
    )

    assert marked.nodes[0].alert_level == "MEDIUM"
    assert marked.nodes[1].alert_level is None
    assert original.nodes[0].alert_level is None


def test_expired_marker_removed():
    from python.network_radar.radar_view import RadarNode, RadarView
    from python.network_radar.radar_alerts import apply_radar_alerts

    tracker = RadarAlertTracker()
    tracker.observe((event(),), 0.0)

    original = RadarView((
        RadarNode("192.0.2.1", "eth0", True),
    ))

    marked = apply_radar_alerts(
        original, tracker.active(0.0)
    )

    cleared = apply_radar_alerts(
        marked, tracker.active(RADAR_ALERT_TTL)
    )

    assert cleared == original


def test_gateway_and_omitted_count_preserved():
    from python.network_radar.radar_view import RadarNode, RadarView
    from python.network_radar.radar_alerts import apply_radar_alerts

    tracker = RadarAlertTracker()
    tracker.observe((event(),), 1.0)

    view = RadarView((
        RadarNode("192.0.2.1", "eth0", True),
    ), 8)

    marked = apply_radar_alerts(view, tracker.active(1.0))

    assert marked.nodes[0].is_gateway
    assert marked.omitted_count == 8
