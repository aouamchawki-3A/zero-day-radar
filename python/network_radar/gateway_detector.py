"""Passive default gateway identity comparison."""

from dataclasses import dataclass

from .snapshot import NetworkSnapshot


@dataclass(frozen=True)
class GatewayChange:
    kind: str
    interface: str
    previous_ips: tuple[str, ...]
    current_ips: tuple[str, ...]
    previous_macs: tuple[str, ...] = ()
    current_macs: tuple[str, ...] = ()


def _gateways(snapshot):
    result = {}

    for route in snapshot.routes:
        if route.gateway is not None:
            result.setdefault(
                route.interface, set()
            ).add(route.gateway)

    return result


def _macs(snapshot):
    result = {}

    for neighbor in snapshot.neighbors:
        key = (neighbor.interface, neighbor.ip)
        result.setdefault(key, set()).add(neighbor.mac)

    return result


def compare_gateways(
    previous: NetworkSnapshot | None,
    current: NetworkSnapshot,
) -> tuple[GatewayChange, ...]:

    if previous is None:
        return ()

    before = _gateways(previous)
    after = _gateways(current)

    old_macs = _macs(previous)
    new_macs = _macs(current)

    changes = []

    for interface in sorted(before.keys() | after.keys()):

        old = before.get(interface, set())
        new = after.get(interface, set())

        if old != new:
            kind = (
                "gateway_ip_changed"
                if len(old) == len(new) == 1
                else "gateway_candidates_changed"
            )

            changes.append(GatewayChange(
                kind,
                interface,
                tuple(sorted(old)),
                tuple(sorted(new)),
            ))

        for ip in sorted(old & new):
            old_mac = old_macs.get((interface, ip), set())
            new_mac = new_macs.get((interface, ip), set())

            if len(old_mac) == len(new_mac) == 1 and old_mac != new_mac:
                changes.append(GatewayChange(
                    "gateway_mac_changed",
                    interface,
                    (ip,),
                    (ip,),
                    tuple(sorted(old_mac)),
                    tuple(sorted(new_mac)),
                ))

    return tuple(changes)
