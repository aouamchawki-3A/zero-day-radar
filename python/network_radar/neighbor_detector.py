"""Passive neighbor identity change detection."""

from dataclasses import dataclass

from .arp_parser import Neighbor


@dataclass(frozen=True)
class NeighborChange:
    kind: str
    interface: str
    ip: str
    previous_macs: tuple[str, ...]
    current_macs: tuple[str, ...]


def _index(neighbors):
    result = {}

    for neighbor in neighbors:
        key = (neighbor.interface, neighbor.ip)
        result.setdefault(key, set()).add(neighbor.mac)

    return result


def compare_neighbors(
    previous: tuple[Neighbor, ...] | None,
    current: tuple[Neighbor, ...],
) -> tuple[NeighborChange, ...]:

    initial = previous is None
    before = _index(previous or ())
    after = _index(current)
    changes = []

    for (interface, ip), macs in sorted(after.items()):
        old = before.get((interface, ip), set())

        if old == macs:
            continue

        if len(macs) > 1:
            kind = "ip_mac_conflict"

        elif not old:
            if initial:
                continue
            kind = "new_neighbor"

        elif len(old) == 1:
            kind = "mac_changed"

        else:
            continue

        changes.append(
            NeighborChange(
                kind=kind,
                interface=interface,
                ip=ip,
                previous_macs=tuple(sorted(old)),
                current_macs=tuple(sorted(macs)),
            )
        )

    return tuple(changes)
