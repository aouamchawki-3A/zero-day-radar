import pytest
from unittest.mock import Mock

from python.network_radar.arp_parser import Neighbor
from python.network_radar.device_intelligence import DeviceIntelligence


DEVICE = Neighbor(
    "192.0.2.10", "88:28:7d:00:00:01", "eth0"
)

CHANGED = Neighbor(
    DEVICE.ip, "88:28:7d:00:00:02", DEVICE.interface
)


@pytest.fixture
def engine():
    vendor = Mock()
    vendor.lookup.return_value = "Example Vendor"
    return DeviceIntelligence(vendor)


def test_device_profile(engine):
    engine.update((DEVICE,), 10.0)
    profile = engine.profile("eth0", DEVICE.ip)

    assert profile.mac == DEVICE.mac
    assert profile.vendor == "Example Vendor"
    assert profile.device_type == "UNKNOWN"
    assert profile.identity_state == "OBSERVED"
    assert DEVICE.mac not in repr(profile)


def test_observation_times(engine):
    engine.update((DEVICE,), 10.0)
    engine.update((DEVICE,), 20.0)

    profile = engine.profile("eth0", DEVICE.ip)
    assert profile.first_observed == 10.0
    assert profile.last_observed == 20.0


def test_changed_identity(engine):
    engine.update((DEVICE,), 10.0)
    engine.update((CHANGED,), 20.0)

    profile = engine.profile("eth0", DEVICE.ip)
    assert profile.mac == CHANGED.mac
    assert profile.first_observed == 20.0


def test_disappeared_device(engine):
    engine.update((DEVICE,), 10.0)
    engine.update((), 20.0)

    assert engine.profile("eth0", DEVICE.ip).mac is None

    engine.update((DEVICE,), 30.0)
    assert engine.profile("eth0", DEVICE.ip).first_observed == 30.0


def test_conflicting_identity(engine):
    engine.update((DEVICE,), 10.0)
    engine.update((DEVICE, CHANGED), 20.0)

    profile = engine.profile("eth0", DEVICE.ip)

    assert profile.identity_state == "CONFLICT"
    assert profile.mac is None
    assert profile.vendor is None
    assert profile.first_observed is None


@pytest.mark.parametrize("timestamp", [
    float("nan"), float("inf"), -1.0
])
def test_invalid_timestamp(engine, timestamp):
    with pytest.raises(ValueError):
        engine.update((DEVICE,), timestamp)


def test_stale_observation(engine):
    engine.update((DEVICE,), 20.0)

    with pytest.raises(ValueError):
        engine.update((CHANGED,), 10.0)

    assert engine.profile("eth0", DEVICE.ip).mac == DEVICE.mac


def test_clear_session(engine):
    engine.update((DEVICE,), 10.0)
    engine.clear()

    assert engine.profile("eth0", DEVICE.ip).identity_state == "UNKNOWN"


def test_device_reachability(engine):
    engine.update((DEVICE,), 10.0, {DEVICE: "STALE"})

    assert engine.profile("eth0", DEVICE.ip).reachability == "STALE"

    engine.update((DEVICE,), 20.0)

    assert engine.profile("eth0", DEVICE.ip).reachability == "UNKNOWN"


def test_changed_mac_does_not_inherit_state(engine):
    engine.update((DEVICE,), 10.0, {DEVICE: "REACHABLE"})
    engine.update((CHANGED,), 20.0, {DEVICE: "REACHABLE"})

    assert engine.profile("eth0", DEVICE.ip).reachability == "UNKNOWN"
