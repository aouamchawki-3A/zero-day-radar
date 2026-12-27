from dataclasses import replace

import pytest

from python.network_radar.arp_parser import Neighbor
from python.network_radar.device_intelligence import DeviceProfile
from python.network_radar.known_devices import KnownDeviceRegistry
from python.network_radar.radar_view import (
    RadarNode,
    RadarView,
    apply_known_devices,
    radar_node_identity,
)


DEVICE = Neighbor(
    "192.168.1.10",
    "02:00:00:00:00:01",
    "eth0",
)

NODE = RadarNode(
    ip=DEVICE.ip,
    interface=DEVICE.interface,
    profile=DeviceProfile(
        identity_state="OBSERVED",
        mac=DEVICE.mac,
    ),
)


@pytest.fixture
def registry():
    result = KnownDeviceRegistry()
    result.remember(DEVICE)
    return result


def test_known_device(registry):
    view = apply_known_devices(
        RadarView((NODE,)),
        registry,
    )

    assert view.nodes[0].is_known
    assert not view.nodes[0].is_approved


@pytest.mark.parametrize("node", [
    replace(NODE, ip="192.168.1.11"),
    replace(NODE, interface="wlan0"),
    replace(NODE, profile=None),
    replace(NODE, profile=DeviceProfile(
        identity_state="CONFLICT",
        mac=DEVICE.mac,
    )),
    replace(NODE, profile=DeviceProfile(
        identity_state="OBSERVED",
        mac="02:00:00:00:00:02",
    )),
    replace(NODE, profile=DeviceProfile(
        identity_state="OBSERVED",
        mac="invalid",
    )),
])
def test_unmatched_identity(registry, node):
    view = apply_known_devices(
        RadarView((node,)),
        registry,
    )

    assert not view.nodes[0].is_known


def test_alert_not_suppressed(registry):
    node = replace(
        NODE,
        alert_kind="mac_changed",
        alert_level="MEDIUM",
    )

    view = apply_known_devices(
        RadarView((node,)),
        registry,
    )

    updated = view.nodes[0]

    assert updated.is_known
    assert updated.alert_kind == "mac_changed"
    assert updated.alert_level == "MEDIUM"


def test_preserve_trust_and_gateway(registry):
    node = replace(
        NODE,
        is_approved=True,
        is_gateway=True,
        trust_revision=7,
    )

    view = apply_known_devices(
        RadarView((node,), omitted_count=3),
        registry,
    )

    assert view.nodes[0] == replace(
        node,
        is_known=True,
    )
    assert view.omitted_count == 3


def test_forgotten_device(registry):
    view = apply_known_devices(
        RadarView((NODE,)),
        registry,
    )

    registry.forget(DEVICE)

    updated = apply_known_devices(view, registry)

    assert not updated.nodes[0].is_known


def test_node_identity():
    assert radar_node_identity(NODE) == DEVICE
    assert radar_node_identity(
        replace(NODE, profile=None)
    ) is None
