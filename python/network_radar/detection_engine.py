"""Combined passive network change detection."""

from dataclasses import dataclass

from .snapshot import NetworkSnapshot
from .neighbor_detector import NeighborChange, compare_neighbors
from .gateway_detector import GatewayChange, compare_gateways


@dataclass(frozen=True)
class NetworkChanges:
    neighbors: tuple[NeighborChange, ...]
    gateways: tuple[GatewayChange, ...]


def detect_network_changes(
    previous: NetworkSnapshot | None,
    current: NetworkSnapshot,
) -> NetworkChanges:

    neighbor_changes = compare_neighbors(
        previous.neighbors if previous is not None else None,
        current.neighbors,
    )

    gateway_changes = compare_gateways(previous, current)

    gateway_mac_keys = {
        (change.interface, change.current_ips[0])
        for change in gateway_changes
        if change.kind == "gateway_mac_changed"
    }

    filtered_neighbors = tuple(
        change for change in neighbor_changes
        if not (
            change.kind == "mac_changed"
            and (change.interface, change.ip) in gateway_mac_keys
        )
    )

    return NetworkChanges(
        neighbors=filtered_neighbors,
        gateways=gateway_changes,
    )
