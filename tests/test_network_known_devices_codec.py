import json
from dataclasses import replace

import pytest

from python.network_radar.arp_parser import Neighbor
from python.network_radar.known_devices import (
    KnownDeviceRegistry,
    MAX_KNOWN_DEVICES,
)
from python.network_radar.known_devices_codec import (
    MAX_STORE_BYTES,
    encode_known_devices,
    decode_known_devices,
)


DEVICE = Neighbor(
    "192.168.1.10",
    "02:00:00:00:00:01",
    "eth0",
)

RECORD = {
    "ip": DEVICE.ip,
    "mac": DEVICE.mac,
    "interface": DEVICE.interface,
}


def document(devices, version=1):
    return json.dumps({
        "version": version,
        "devices": devices,
    }).encode("utf-8")


def test_round_trip():
    registry = KnownDeviceRegistry()
    registry.remember(DEVICE)

    payload = encode_known_devices(registry)
    restored = decode_known_devices(payload)

    assert restored.is_known(DEVICE)
    assert restored.snapshot() == registry.snapshot()
    assert encode_known_devices(restored) == payload


def test_empty_registry():
    registry = KnownDeviceRegistry()

    assert decode_known_devices(
        encode_known_devices(registry)
    ).snapshot() == ()


@pytest.mark.parametrize("payload", [
    b"",
    b"\xff",
    b"[]",
    b"{}",
    b'{"version":1,"version":1,"devices":[]}',
    document([], version=2),
    document([], version=True),
    document({}),
    document([None]),
    document([{}]),
    document([{**RECORD, "extra": True}]),
    document([{**RECORD, "ip": "999.1.1.1"}]),
    document([{**RECORD, "mac": []}]),
    document([{**RECORD, "interface": "../eth0"}]),
    document([RECORD, RECORD]),
    b"[" * 2000 + b"]" * 2000,
])
def test_invalid_data_rejected(payload):
    with pytest.raises(ValueError):
        decode_known_devices(payload)


def test_oversized_data():
    with pytest.raises(ValueError):
        decode_known_devices(
            b" " * (MAX_STORE_BYTES + 1)
        )


def test_excessive_device_count():
    with pytest.raises(ValueError):
        decode_known_devices(
            document([RECORD] * (MAX_KNOWN_DEVICES + 1))
        )


def test_maximum_capacity_round_trip():
    registry = KnownDeviceRegistry()

    for i in range(MAX_KNOWN_DEVICES):
        assert registry.remember(replace(
            DEVICE,
            ip=f"10.1.{i // 254}.{i % 254 + 1}",
        ))

    payload = encode_known_devices(registry)

    assert len(payload) <= MAX_STORE_BYTES
    assert decode_known_devices(
        payload
    ).snapshot() == registry.snapshot()
