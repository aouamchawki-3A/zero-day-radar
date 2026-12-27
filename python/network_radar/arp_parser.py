"""Passive Linux ARP table parser."""

import re
from dataclasses import dataclass
from ipaddress import IPv4Address


@dataclass(frozen=True)
class Neighbor:
    ip: str
    mac: str
    interface: str


def parse_arp_table(text: str) -> tuple[Neighbor, ...]:
    lines = text.splitlines()

    if not lines or lines[0].split() != (
        "IP address HW type Flags HW address Mask Device".split()
    ):
        raise ValueError("Invalid ARP table header")

    neighbors = []

    for line in lines[1:]:
        if not line.strip():
            continue

        fields = line.split()

        if len(fields) != 6:
            raise ValueError("Invalid ARP table row")

        ip, hw_type, flags, mac, _, interface = fields

        if not all(
            re.fullmatch(r"0x[0-9a-fA-F]{1,8}", value)
            for value in (hw_type, flags)
        ):
            raise ValueError("Invalid ARP flags")

        if int(hw_type, 16) != 1:
            continue

        if not (int(flags, 16) & 0x2):
            continue

        address = IPv4Address(ip)

        if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac):
            raise ValueError("Invalid MAC address")

        mac = mac.lower()

        if mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
            continue

        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface):
            raise ValueError("Unsupported network interface")

        neighbors.append(Neighbor(str(address), mac, interface))

    return tuple(dict.fromkeys(neighbors))
