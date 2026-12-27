"""Passive Linux IPv4 default route parser."""

import re
import sys
from dataclasses import dataclass
from ipaddress import IPv4Address


@dataclass(frozen=True)
class DefaultRoute:
    interface: str
    gateway: str | None
    metric: int


def parse_default_routes(text: str) -> tuple[DefaultRoute, ...]:
    lines = text.splitlines()

    header = (
        "Iface Destination Gateway Flags RefCnt Use "
        "Metric Mask MTU Window IRTT"
    ).split()

    if not lines or lines[0].split() != header:
        raise ValueError("Invalid route table header")

    routes = []

    for line in lines[1:]:
        if not line.strip():
            continue

        fields = line.split()

        if len(fields) != 11:
            raise ValueError("Invalid route table row")

        interface, destination, gateway, flags = fields[:4]
        metric, mask = fields[6:8]

        if not all(
            re.fullmatch(r"[0-9a-fA-F]{8}", value)
            for value in (destination, gateway, mask)
        ):
            raise ValueError("Invalid route address")

        if not re.fullmatch(r"[0-9a-fA-F]{1,8}", flags):
            raise ValueError("Invalid route flags")

        flag_value = int(flags, 16)

        if int(destination, 16) or int(mask, 16):
            continue

        if not (flag_value & 1) or flag_value & 0x200:
            continue

        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface):
            raise ValueError("Unsupported network interface")

        if not re.fullmatch(r"[0-9]{1,10}", metric):
            raise ValueError("Invalid route metric")

        metric_value = int(metric)

        if metric_value > 0xffffffff:
            raise ValueError("Route metric out of range")

        raw_gateway = int(gateway, 16)

        if flag_value & 2:
            if not raw_gateway:
                raise ValueError("Missing gateway address")

            address = str(IPv4Address(
                raw_gateway.to_bytes(4, sys.byteorder)
            ))

        else:
            if raw_gateway:
                raise ValueError("Unexpected gateway address")

            address = None

        routes.append(
            DefaultRoute(interface, address, metric_value)
        )

    return tuple(sorted(
        set(routes),
        key=lambda r: (r.metric, r.interface, r.gateway or ""),
    ))
