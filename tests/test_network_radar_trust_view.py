from python.network_radar.arp_parser import Neighbor
from python.network_radar.device_trust import DeviceTrustRegistry
from python.network_radar.radar_view import (
    RadarNode, RadarView, apply_radar_trust,
)
from python.network_radar.radar_alerts import (
    RadarAlert, apply_radar_alerts,
)


DEVICE = Neighbor(
    "192.168.1.10", "02:00:00:00:00:01", "eth0"
)

NODE = RadarNode(DEVICE.ip, DEVICE.interface)
VIEW = RadarView((NODE,))


def test_default_unapproved():
    registry = DeviceTrustRegistry()
    registry.update((DEVICE,))
    result = apply_radar_trust(VIEW, registry)
    assert not result.nodes[0].is_approved


def test_approved_radar_node():
    registry = DeviceTrustRegistry()
    registry.update((DEVICE,))
    registry.approve(DEVICE.interface, DEVICE.ip)

    result = apply_radar_trust(VIEW, registry)

    assert result.nodes[0].is_approved
    assert not VIEW.nodes[0].is_approved


def test_gateway_not_automatically_approved():
    registry = DeviceTrustRegistry()
    gateway = RadarNode(DEVICE.ip, DEVICE.interface, True)
    result = apply_radar_trust(RadarView((gateway,)), registry)

    assert result.nodes[0].is_gateway
    assert not result.nodes[0].is_approved


def test_trust_preserves_security_alert():
    registry = DeviceTrustRegistry()
    registry.update((DEVICE,))
    registry.approve(DEVICE.interface, DEVICE.ip)

    alerts = {
        (DEVICE.interface, DEVICE.ip):
            RadarAlert("mac_changed", "HIGH", 1.0)
    }

    result = apply_radar_trust(
        apply_radar_alerts(VIEW, alerts), registry
    )

    assert result.nodes[0].is_approved
    assert result.nodes[0].alert_level == "HIGH"
    assert result.nodes[0].alert_kind == "mac_changed"

    assert result == apply_radar_alerts(
        apply_radar_trust(VIEW, registry), alerts
    )
