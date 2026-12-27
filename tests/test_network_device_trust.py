import pytest

from python.network_radar.arp_parser import Neighbor
from python.network_radar.device_trust import DeviceTrustRegistry


DEVICE = Neighbor(
    "192.168.1.10", "02:00:00:00:00:01", "eth0"
)

CHANGED = Neighbor(
    DEVICE.ip, "02:00:00:00:00:02", DEVICE.interface
)


def test_unknown_device():
    registry = DeviceTrustRegistry()
    assert not registry.approve("eth0", DEVICE.ip)
    registry.update((DEVICE,))
    assert not registry.is_approved("eth0", DEVICE.ip)


def test_approved_device():
    registry = DeviceTrustRegistry()
    registry.update((DEVICE,))
    assert registry.approve("eth0", DEVICE.ip)
    registry.update((DEVICE, DEVICE))
    assert registry.is_approved("eth0", DEVICE.ip)


def test_revoke_device():
    registry = DeviceTrustRegistry()
    registry.update((DEVICE,))
    registry.approve("eth0", DEVICE.ip)
    registry.revoke("eth0", DEVICE.ip)
    assert not registry.is_approved("eth0", DEVICE.ip)


def test_conflicting_devices_cannot_be_approved():
    registry = DeviceTrustRegistry()
    registry.update((DEVICE, CHANGED))
    assert not registry.approve("eth0", DEVICE.ip)


@pytest.mark.parametrize("neighbors", [
    (),
    (CHANGED,),
    (DEVICE, CHANGED),
    (Neighbor(DEVICE.ip, DEVICE.mac, "wlan0"),),
    (Neighbor("192.168.1.11", DEVICE.mac, "eth0"),),
])
def test_identity_change_invalidates_trust(neighbors):
    registry = DeviceTrustRegistry()
    registry.update((DEVICE,))
    assert registry.approve("eth0", DEVICE.ip)
    registry.update(neighbors)
    assert not registry.is_approved("eth0", DEVICE.ip)
    registry.update((DEVICE,))
    assert not registry.is_approved("eth0", DEVICE.ip)


def test_session_isolation():
    first = DeviceTrustRegistry()
    second = DeviceTrustRegistry()

    first.update((DEVICE,))
    second.update((DEVICE,))

    first.approve("eth0", DEVICE.ip)
    assert not second.is_approved("eth0", DEVICE.ip)
