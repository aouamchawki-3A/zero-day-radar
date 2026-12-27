"""Bounded, versioned known-device serialization."""

import json

from .arp_parser import Neighbor
from .known_devices import (
    KnownDeviceRegistry,
    MAX_KNOWN_DEVICES,
)


FORMAT_VERSION = 1
MAX_STORE_BYTES = 32 * 1024


def _unique_object(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")

        result[key] = value

    return result


def encode_known_devices(
    registry: KnownDeviceRegistry,
) -> bytes:
    document = {
        "version": FORMAT_VERSION,
        "devices": [
            {
                "ip": device.ip,
                "mac": device.mac,
                "interface": device.interface,
            }
            for device in registry.snapshot()
        ],
    }

    payload = json.dumps(
        document,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")

    if len(payload) > MAX_STORE_BYTES:
        raise ValueError("Known-device data too large")

    return payload


def decode_known_devices(
    payload: bytes,
) -> KnownDeviceRegistry:
    if not isinstance(payload, bytes):
        raise ValueError("Invalid known-device data")

    if len(payload) > MAX_STORE_BYTES:
        raise ValueError("Known-device data too large")

    try:
        document = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_unique_object,
        )
    except (ValueError, RecursionError):
        raise ValueError(
            "Invalid known-device data"
        ) from None

    if (
        not isinstance(document, dict)
        or set(document) != {"version", "devices"}
        or type(document["version"]) is not int
        or document["version"] != FORMAT_VERSION
    ):
        raise ValueError("Unsupported known-device format")

    devices = document["devices"]

    if (
        not isinstance(devices, list)
        or len(devices) > MAX_KNOWN_DEVICES
    ):
        raise ValueError("Invalid known-device list")

    registry = KnownDeviceRegistry()

    for item in devices:
        if (
            not isinstance(item, dict)
            or set(item) != {"ip", "mac", "interface"}
        ):
            raise ValueError("Invalid device record")

        neighbor = Neighbor(
            item["ip"],
            item["mac"],
            item["interface"],
        )

        if (
            registry.is_known(neighbor)
            or not registry.remember(neighbor)
        ):
            raise ValueError("Invalid device identity")

    return registry
