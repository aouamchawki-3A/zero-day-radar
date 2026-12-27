import pytest

from threading import Event
from unittest.mock import Mock

from dashboard import LiveSOCDashboard
from python.network_radar.dashboard_bridge import NetworkUpdate
from python.network_radar.radar_view import RadarNode, RadarView


VIEW = RadarView((
    RadarNode("192.0.2.1", "eth0", True),
))

UPDATE = NetworkUpdate(
    "READY", "", 1, 1, radar_view=VIEW
)


@pytest.fixture
def dashboard():
    d = LiveSOCDashboard.__new__(LiveSOCDashboard)

    d.is_running = True
    d.closing = False
    d.stop_event = Event()
    d.network_stop_event = Event()
    d.network_enabled = True

    d.network_health_state = "READY"
    d.network_liveness_state = "RESPONSIVE"
    d.network_watchdog_timed_out = False
    d.network_dropped_events = 0
    d.network_update = UPDATE
    from python.network_radar.radar_alerts import RadarAlertTracker

    d.network_radar_alerts = RadarAlertTracker()
    d.process_output = Mock()

    d.network_status_label = Mock()
    d.network_toggle = Mock()
    d.radar_panel = Mock()
    d.log = Mock()

    d.network_watchdog = Mock()
    d.network_watchdog.has_heartbeat = True
    d.network_watchdog.expired.return_value = False

    return d


def test_ready_dashboard(dashboard):
    dashboard.render_network_status()
    dashboard.radar_panel.set_view.assert_called_with(
        VIEW, "READY"
    )


def test_offline_dashboard(dashboard):
    dashboard.network_enabled = False
    dashboard.render_network_status()
    dashboard.radar_panel.set_view.assert_called_with(
        None, "OFFLINE"
    )


def test_stopping_dashboard(dashboard):
    dashboard.stop_event.set()
    dashboard.render_network_status()
    dashboard.radar_panel.set_view.assert_called_with(
        None, "STOPPING"
    )


def test_degraded_dashboard(dashboard):
    dashboard.network_health_state = "DEGRADED"
    dashboard.render_network_status()
    dashboard.radar_panel.set_view.assert_called_with(
        VIEW, "DEGRADED"
    )


def test_watchdog_clears_stale_view(dashboard):
    d = dashboard

    d.network_watchdog.expired.return_value = True
    d.check_network_watchdog()
    d.render_network_status()

    assert d.network_update is None
    d.radar_panel.set_view.assert_called_with(
        None, "NOT READY"
    )

    d.network_watchdog.expired.return_value = False
    d.check_network_watchdog()
    d.render_network_status()

    d.radar_panel.set_view.assert_called_with(
        None, "READY / NO DATA"
    )

    d.handle_network_message("network_result", UPDATE)
    d.render_network_status()

    d.radar_panel.set_view.assert_called_with(
        VIEW, "READY"
    )


def test_view_navigation(dashboard):
    d = dashboard
    d.radar_visible = False
    d.log_area = Mock()
    d.btn_radar_view = Mock()
    d.log_container = Mock()
    d.log_toolbar = Mock()
    d.display_status = Mock()
    d.network_strip = Mock()
    d.activity_frame = Mock()

    d.toggle_radar_view()
    assert d.radar_visible

    d.log_area.pack_forget.assert_called_once()
    d.radar_panel.pack.assert_called_once()

    d.toggle_radar_view()
    assert not d.radar_visible

    d.radar_panel.pack_forget.assert_called_once()
    d.log_area.pack.assert_called_once()

    d.log_toolbar.pack_forget.assert_called_once()
    d.display_status.pack_forget.assert_called_once()
    d.activity_frame.pack_forget.assert_called_once()

    d.log_toolbar.pack.assert_called_once()
    d.display_status.pack.assert_called_once()
    d.activity_frame.pack.assert_called_once()

    d.log_container.config.assert_called_with(
        text=" LIVE EVENT STREAM "
    )



ALERT_EVENT = {
    "source": "network_radar",
    "event": "gateway_mac_changed",
    "level": "MEDIUM",
    "detail": "eth0/192.0.2.1",
}


def test_live_alert_overlay(dashboard, monkeypatch):
    d = dashboard

    monkeypatch.setattr(
        "dashboard.time.monotonic", lambda: 10.0
    )

    update = NetworkUpdate(
        "READY", "", 1, 1,
        risk_events=(ALERT_EVENT,),
        radar_view=VIEW,
    )

    d.handle_network_message("network_result", update)
    d.render_network_status()

    marked, status = d.radar_panel.set_view.call_args.args

    assert marked.nodes[0].alert_level == "MEDIUM"
    assert status == "READY"
    assert VIEW.nodes[0].alert_level is None

    d.process_output.assert_called_once()

    d.handle_network_message("network_result", UPDATE)
    d.render_network_status()

    marked, _ = d.radar_panel.set_view.call_args.args
    assert marked.nodes[0].alert_level == "MEDIUM"

    monkeypatch.setattr(
        "dashboard.time.monotonic", lambda: 70.0
    )

    d.render_network_status()
    d.radar_panel.set_view.assert_called_with(VIEW, "READY")
    d.process_output.assert_called_once()


def test_offline_clears_visual_alerts(dashboard):
    d = dashboard
    d.network_radar_alerts.observe((ALERT_EVENT,), 1.0)

    d.network_enabled = False
    d.render_network_status()

    assert d.network_radar_alerts.active(1.0) == {}


def test_unrelated_event_not_marked(dashboard):
    d = dashboard

    update = NetworkUpdate(
        "READY", "", 1, 1,
        risk_events=(dict(ALERT_EVENT, source="other"),),
        radar_view=VIEW,
    )

    d.handle_network_message("network_result", update)
    d.render_network_status()

    d.radar_panel.set_view.assert_called_with(VIEW, "READY")
    d.process_output.assert_not_called()


from python.network_radar.arp_parser import Neighbor
from python.network_radar.device_trust import DeviceTrustRegistry


TRUST_DEVICE = Neighbor(
    "192.0.2.1", "02:00:00:00:00:01", "eth0"
)

TRUST_UPDATE = NetworkUpdate(
    "READY", "", 1, 1,
    radar_view=VIEW,
    trust_neighbors=(TRUST_DEVICE,),
)


@pytest.fixture
def approved_dashboard(dashboard):
    d = dashboard
    d.network_device_trust = DeviceTrustRegistry()
    d.handle_network_message("network_result", TRUST_UPDATE)
    assert d.network_device_trust.approve("eth0", TRUST_DEVICE.ip)
    return d


def test_dashboard_trust_overlay(approved_dashboard):
    d = approved_dashboard
    d.render_network_status()
    view, status = d.radar_panel.set_view.call_args.args
    assert status == "READY"
    assert view.nodes[0].is_approved


@pytest.mark.parametrize("status", ["RETRY", "ERROR"])
def test_failed_poll_clears_trust(approved_dashboard, status):
    d = approved_dashboard
    d.handle_network_message(
        "network_result", NetworkUpdate(status, "", None, None)
    )
    assert not d.network_device_trust.is_approved(
        "eth0", TRUST_DEVICE.ip
    )


def test_timeout_clears_trust(approved_dashboard):
    d = approved_dashboard
    d.network_watchdog.expired.return_value = True
    d.check_network_watchdog()
    assert not d.network_device_trust.is_approved(
        "eth0", TRUST_DEVICE.ip
    )


def test_sensor_failure_clears_trust(approved_dashboard):
    d = approved_dashboard
    d.handle_network_message("network_error", "sensor_failed")
    assert not d.network_device_trust.is_approved(
        "eth0", TRUST_DEVICE.ip
    )


@pytest.mark.parametrize("stop", [False, True])
def test_inactive_dashboard_clears_trust(approved_dashboard, stop):
    d = approved_dashboard
    if stop:
        d.stop_event.set()
    else:
        d.network_enabled = False

    d.render_network_status()

    assert not d.network_device_trust.is_approved(
        "eth0", TRUST_DEVICE.ip
    )


def test_approval_does_not_filter_alerts(approved_dashboard):
    d = approved_dashboard
    update = NetworkUpdate(
        "READY", "", 1, 1,
        risk_events=(ALERT_EVENT,),
        radar_view=VIEW,
        trust_neighbors=(TRUST_DEVICE,),
    )

    d.handle_network_message("network_result", update)
    d.render_network_status()

    view, _ = d.radar_panel.set_view.call_args.args

    assert view.nodes[0].is_approved
    assert view.nodes[0].alert_level == "MEDIUM"
    d.process_output.assert_called_once()


@pytest.fixture
def trust_dashboard(dashboard):
    d = dashboard
    d.network_device_trust = DeviceTrustRegistry()
    d.handle_network_message("network_result", TRUST_UPDATE)
    d.render_network_status()
    return d


def current_node(d):
    view = d.radar_panel.set_view.call_args.args[0]
    return view.nodes[0]


def test_manual_trust_actions(trust_dashboard):
    d = trust_dashboard

    assert d.handle_radar_trust_action("approve", current_node(d))
    assert current_node(d).is_approved

    assert d.handle_radar_trust_action("revoke", current_node(d))
    assert not current_node(d).is_approved


def test_stale_identity_cannot_be_approved(trust_dashboard):
    d = trust_dashboard
    old_node = current_node(d)

    changed = Neighbor(
        TRUST_DEVICE.ip, "02:00:00:00:00:02", "eth0"
    )

    d.handle_network_message("network_result", NetworkUpdate(
        "READY", "", 1, 1,
        radar_view=VIEW,
        trust_neighbors=(changed,),
    ))

    assert not d.handle_radar_trust_action("approve", old_node)


def test_active_alert_blocks_approval(trust_dashboard, monkeypatch):
    d = trust_dashboard
    monkeypatch.setattr("dashboard.time.monotonic", lambda: 10.0)
    d.network_radar_alerts.observe((ALERT_EVENT,), 10.0)

    assert not d.handle_radar_trust_action("approve", current_node(d))


def test_expired_watchdog_blocks_approval(trust_dashboard):
    d = trust_dashboard
    d.network_watchdog.expired.return_value = True

    assert not d.handle_radar_trust_action("approve", current_node(d))


def test_degraded_allows_only_revocation(trust_dashboard):
    d = trust_dashboard

    assert d.handle_radar_trust_action("approve", current_node(d))
    d.network_health_state = "DEGRADED"

    assert d.handle_radar_trust_action("revoke", current_node(d))
    assert not d.handle_radar_trust_action("approve", current_node(d))


@pytest.mark.parametrize("condition", ["stop", "closing", "no_heartbeat"])
def test_inactive_controls_block_approval(trust_dashboard, condition):
    d = trust_dashboard

    if condition == "stop":
        d.stop_event.set()
    elif condition == "closing":
        d.closing = True
    else:
        d.network_watchdog.has_heartbeat = False

    assert not d.handle_radar_trust_action("approve", current_node(d))


from dataclasses import replace
from python.network_radar.device_intelligence import DeviceIntelligence


@pytest.fixture
def intelligent_dashboard(dashboard):
    d = dashboard
    vendor = Mock()
    vendor.lookup.return_value = "Example Vendor"

    d.network_device_intelligence = DeviceIntelligence(vendor)
    d.network_device_trust = DeviceTrustRegistry()

    d.handle_network_message(
        "network_result",
        replace(TRUST_UPDATE, observed_at=10.0),
    )
    d.render_network_status()
    return d


def test_live_device_intelligence(intelligent_dashboard):
    d = intelligent_dashboard
    profile = current_node(d).profile

    assert profile.mac == TRUST_DEVICE.mac
    assert profile.vendor == "Example Vendor"
    assert profile.first_observed == 10.0
    assert TRUST_DEVICE.mac not in repr(current_node(d))

    d.handle_network_message(
        "network_result",
        replace(TRUST_UPDATE, observed_at=20.0),
    )
    d.render_network_status()

    profile = current_node(d).profile
    assert profile.first_observed == 10.0
    assert profile.last_observed == 20.0


@pytest.mark.parametrize("status", ["ERROR", "RETRY"])
def test_failed_poll_clears_intelligence(intelligent_dashboard, status):
    d = intelligent_dashboard

    d.handle_network_message(
        "network_result",
        NetworkUpdate(status, "", None, None),
    )

    assert d.network_device_intelligence.profile(
        "eth0", TRUST_DEVICE.ip
    ).mac is None


def test_timeout_clears_intelligence(intelligent_dashboard):
    d = intelligent_dashboard
    d.network_watchdog.expired.return_value = True
    d.check_network_watchdog()

    assert d.network_device_intelligence.profile(
        "eth0", TRUST_DEVICE.ip
    ).mac is None


def test_sensor_error_clears_intelligence(intelligent_dashboard):
    d = intelligent_dashboard
    d.handle_network_message("network_error", "sensor_failed")

    assert d.network_device_intelligence.profile(
        "eth0", TRUST_DEVICE.ip
    ).mac is None


def test_offline_clears_intelligence(intelligent_dashboard):
    d = intelligent_dashboard
    d.network_enabled = False
    d.render_network_status()

    assert d.network_device_intelligence.profile(
        "eth0", TRUST_DEVICE.ip
    ).mac is None


from python.network_radar.known_device_memory import (
    KnownDeviceMemory,
)


@pytest.fixture
def known_dashboard(intelligent_dashboard, tmp_path):
    d = intelligent_dashboard

    d.network_device_memory = KnownDeviceMemory(
        tmp_path / "network-known"
    )

    d.render_network_status()
    return d


def test_dashboard_remember_device(
    known_dashboard, tmp_path,
):
    d = known_dashboard

    assert d.handle_radar_trust_action(
        "remember", current_node(d)
    )

    node = current_node(d)

    assert node.is_known
    assert not node.is_approved

    restored = KnownDeviceMemory(
        tmp_path / "network-known"
    )

    assert restored.is_known(TRUST_DEVICE)


def test_forget_preserves_session_approval(
    known_dashboard,
):
    d = known_dashboard

    assert d.handle_radar_trust_action(
        "remember", current_node(d)
    )

    assert d.handle_radar_trust_action(
        "approve", current_node(d)
    )

    assert d.handle_radar_trust_action(
        "forget", current_node(d)
    )

    assert not current_node(d).is_known
    assert current_node(d).is_approved


def test_stale_identity_cannot_be_remembered(
    known_dashboard, tmp_path,
):
    d = known_dashboard
    old = current_node(d)

    changed = replace(
        TRUST_DEVICE,
        mac="02:00:00:00:00:02",
    )

    d.handle_network_message(
        "network_result",
        replace(
            TRUST_UPDATE,
            trust_neighbors=(changed,),
            observed_at=20.0,
        ),
    )

    assert not d.handle_radar_trust_action(
        "remember", old
    )

    assert not (tmp_path / "network-known").exists()


def test_mismatched_profile_rejected(
    known_dashboard,
):
    d = known_dashboard
    node = current_node(d)

    altered = replace(
        node,
        profile=replace(
            node.profile,
            mac="02:00:00:00:00:02",
        ),
    )

    assert not d.handle_radar_trust_action(
        "remember", altered
    )

    assert d.network_device_memory.snapshot() == ()


def test_conflicting_identity_cannot_be_saved(
    known_dashboard,
):
    d = known_dashboard

    changed = replace(
        TRUST_DEVICE,
        mac="02:00:00:00:00:02",
    )

    d.handle_network_message(
        "network_result",
        replace(
            TRUST_UPDATE,
            trust_neighbors=(TRUST_DEVICE, changed),
            observed_at=20.0,
        ),
    )

    d.render_network_status()

    assert not d.handle_radar_trust_action(
        "remember", current_node(d)
    )


def test_active_alert_blocks_remember(
    known_dashboard, monkeypatch,
):
    d = known_dashboard

    monkeypatch.setattr(
        "dashboard.time.monotonic", lambda: 10.0
    )

    d.network_radar_alerts.observe(
        (ALERT_EVENT,), 10.0
    )

    assert not d.handle_radar_trust_action(
        "remember", current_node(d)
    )


def test_known_device_still_has_alerts(
    known_dashboard, monkeypatch,
):
    d = known_dashboard

    monkeypatch.setattr(
        "dashboard.time.monotonic", lambda: 10.0
    )

    assert d.handle_radar_trust_action(
        "remember", current_node(d)
    )

    d.network_radar_alerts.observe(
        (ALERT_EVENT,), 10.0
    )

    d.render_network_status()

    assert current_node(d).is_known
    assert current_node(d).alert_level == "MEDIUM"


@pytest.mark.parametrize("condition", [
    "stop",
    "closing",
    "no_heartbeat",
    "expired",
])
def test_inactive_memory_action_rejected(
    known_dashboard, condition,
):
    d = known_dashboard

    if condition == "stop":
        d.stop_event.set()
    elif condition == "closing":
        d.closing = True
    elif condition == "no_heartbeat":
        d.network_watchdog.has_heartbeat = False
    else:
        d.network_watchdog.expired.return_value = True

    assert not d.handle_radar_trust_action(
        "remember", current_node(d)
    )


def test_degraded_allows_forget_only(
    known_dashboard,
):
    d = known_dashboard

    assert d.handle_radar_trust_action(
        "remember", current_node(d)
    )

    d.network_health_state = "DEGRADED"

    assert d.handle_radar_trust_action(
        "forget", current_node(d)
    )

    assert not d.handle_radar_trust_action(
        "remember", current_node(d)
    )


def test_memory_failure_does_not_stop_radar(
    known_dashboard, monkeypatch,
):
    d = known_dashboard

    def fail(*args, **kwargs):
        raise OSError("Simulated failure")

    monkeypatch.setattr(
        "python.network_radar.known_device_memory.save_known_devices",
        fail,
    )

    assert not d.handle_radar_trust_action(
        "remember", current_node(d)
    )

    view, status = d.radar_panel.set_view.call_args.args

    assert status == "READY"
    assert not view.known_memory_available
    assert not view.nodes[0].is_known
    assert d.is_running


@pytest.mark.parametrize("action", ["remember", "forget"])
def test_busy_memory_preserves_radar(
    known_dashboard, tmp_path, monkeypatch, action,
):
    from unittest.mock import Mock

    from python.network_radar.known_devices_store import (
        known_devices_transaction,
    )

    d = known_dashboard

    if action == "forget":
        assert d.handle_radar_trust_action(
            "remember", current_node(d)
        )

    logger = Mock()
    monkeypatch.setattr(d, "log", logger)

    was_known = action == "forget"
    path = tmp_path / "network-known"

    with known_devices_transaction(path):
        assert not d.handle_radar_trust_action(
            action, current_node(d)
        )

        logger.assert_any_call(
            "Known-device memory busy. Please retry.",
            "INFO",
        )

        assert d.network_device_memory.available
        assert d.is_running
        assert current_node(d).is_known == was_known

    assert d.handle_radar_trust_action(
        action, current_node(d)
    )

    assert current_node(d).is_known != was_known
