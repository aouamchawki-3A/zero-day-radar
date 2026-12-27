from dataclasses import replace

import pytest

from python.network_radar.arp_parser import Neighbor
from python.network_radar.device_trust import DeviceTrustRegistry
from python.network_radar.known_devices import (
    KnownDeviceRegistry,
    MAX_KNOWN_DEVICES,
)


DEVICE = Neighbor(
    "192.168.1.10",
    "02:00:00:00:00:01",
    "eth0",
)


def test_remember_and_forget():
    registry = KnownDeviceRegistry()

    assert not registry.is_known(DEVICE)
    assert registry.remember(DEVICE)
    assert registry.is_known(DEVICE)
    assert registry.forget(DEVICE)
    assert not registry.is_known(DEVICE)
    assert not registry.forget(DEVICE)


def test_duplicate_identity():
    registry = KnownDeviceRegistry()

    assert registry.remember(DEVICE)
    assert registry.remember(DEVICE)
    assert registry.snapshot() == (DEVICE,)


@pytest.mark.parametrize("changed", [
    replace(DEVICE, ip="192.168.1.11"),
    replace(DEVICE, mac="02:00:00:00:00:02"),
    replace(DEVICE, interface="wlan0"),
])
def test_changed_identity_is_not_known(changed):
    registry = KnownDeviceRegistry()
    registry.remember(DEVICE)

    assert not registry.is_known(changed)


@pytest.mark.parametrize("invalid", [
    None,
    replace(DEVICE, ip="999.168.1.10"),
    replace(DEVICE, ip="192.168.001.10"),
    replace(DEVICE, mac="invalid"),
    replace(DEVICE, mac="00:00:00:00:00:00"),
    replace(DEVICE, mac="ff:ff:ff:ff:ff:ff"),
    replace(DEVICE, interface=""),
    replace(DEVICE, interface="../eth0"),
])
def test_invalid_identity(invalid):
    registry = KnownDeviceRegistry()

    assert not registry.remember(invalid)
    assert not registry.is_known(invalid)
    assert registry.snapshot() == ()


def test_capacity_limit():
    registry = KnownDeviceRegistry()

    devices = [
        replace(
            DEVICE,
            ip=f"10.1.{i // 254}.{i % 254 + 1}",
        )
        for i in range(MAX_KNOWN_DEVICES + 1)
    ]

    for device in devices[:-1]:
        assert registry.remember(device)

    assert registry.remember(devices[0])
    assert not registry.remember(devices[-1])
    assert len(registry.snapshot()) == MAX_KNOWN_DEVICES

    assert registry.forget(devices[0])
    assert registry.remember(devices[-1])


def test_known_does_not_grant_trust():
    known = KnownDeviceRegistry()
    trust = DeviceTrustRegistry()

    assert known.remember(DEVICE)
    trust.update((DEVICE,))

    assert known.is_known(DEVICE)
    assert not trust.is_approved(
        DEVICE.interface, DEVICE.ip
    )


def test_registry_isolation():
    first = KnownDeviceRegistry()
    second = KnownDeviceRegistry()

    first.remember(DEVICE)

    assert not second.is_known(DEVICE)


def test_clear():
    registry = KnownDeviceRegistry()
    registry.remember(DEVICE)
    registry.clear()

    assert registry.snapshot() == ()
