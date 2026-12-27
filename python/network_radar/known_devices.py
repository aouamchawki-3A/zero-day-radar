"""Explicitly remembered network device identities."""

import re
from ipaddress import IPv4Address

from .arp_parser import Neighbor


MAX_KNOWN_DEVICES = 256


def valid_identity(neighbor: Neighbor) -> bool:
    if not isinstance(neighbor, Neighbor):
        return False

    if not all(
        isinstance(value, str)
        for value in (
            neighbor.ip,
            neighbor.mac,
            neighbor.interface,
        )
    ):
        return False

    try:
        if str(IPv4Address(neighbor.ip)) != neighbor.ip:
            return False
    except ValueError:
        return False

    if not re.fullmatch(
        r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}",
        neighbor.mac,
    ):
        return False

    if (
        neighbor.mac == "00:00:00:00:00:00"
        or int(neighbor.mac[:2], 16) & 1
    ):
        return False

    return bool(re.fullmatch(
        r"[A-Za-z0-9_.-]{1,15}",
        neighbor.interface,
    ))


class KnownDeviceRegistry:

    def __init__(self):
        self._known: set[Neighbor] = set()

    def remember(self, neighbor: Neighbor) -> bool:
        if not valid_identity(neighbor):
            return False

        if neighbor in self._known:
            return True

        if len(self._known) >= MAX_KNOWN_DEVICES:
            return False

        self._known.add(neighbor)
        return True

    def forget(self, neighbor: Neighbor) -> bool:
        if not self.is_known(neighbor):
            return False

        self._known.remove(neighbor)
        return True

    def is_known(self, neighbor: Neighbor) -> bool:
        return (
            valid_identity(neighbor)
            and neighbor in self._known
        )

    def snapshot(self) -> tuple[Neighbor, ...]:
        return tuple(sorted(
            self._known,
            key=lambda item: (
                item.interface,
                item.ip,
                item.mac,
            ),
        ))

    def clear(self):
        self._known.clear()
