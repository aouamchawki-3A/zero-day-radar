"""Passive network snapshot collection."""

import time
from dataclasses import dataclass
from pathlib import Path

from .arp_parser import Neighbor
from .arp_reader import read_arp_table
from .route_parser import DefaultRoute
from .route_reader import read_default_routes


class SnapshotChangedError(RuntimeError):
    """Default routes changed during collection."""


@dataclass(frozen=True)
class NetworkSnapshot:
    neighbors: tuple[Neighbor, ...]
    routes: tuple[DefaultRoute, ...]
    monotonic_time: float


def capture_network_snapshot(
    arp_path: str | Path = "/proc/net/arp",
    route_path: str | Path = "/proc/net/route",
) -> NetworkSnapshot:

    routes_before = read_default_routes(route_path)

    neighbors = read_arp_table(arp_path)

    routes_after = read_default_routes(route_path)

    if routes_before != routes_after:
        raise SnapshotChangedError(
            "Default routes changed during snapshot"
        )

    return NetworkSnapshot(
        neighbors=neighbors,
        routes=routes_after,
        monotonic_time=time.monotonic(),
    )
