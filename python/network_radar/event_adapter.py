"""Convert network changes into security risk events."""

from .detection_engine import NetworkChanges


def _event(kind: str, interface: str, ip: str) -> dict[str, str]:
    return {
        "source": "network_radar",
        "event": kind,
        "level": "MEDIUM",
        "detail": f"{interface}/{ip}",
    }


def network_risk_events(
    changes: NetworkChanges,
) -> tuple[dict[str, str], ...]:

    events = []

    for change in changes.neighbors:

        if change.kind in ("mac_changed", "ip_mac_conflict"):
            events.append(_event(
                change.kind,
                change.interface,
                change.ip,
            ))

    for change in changes.gateways:

        if change.kind == "gateway_mac_changed":

            if (
                len(change.current_ips) != 1
                or change.previous_ips != change.current_ips
            ):
                raise ValueError("Invalid gateway identity change")

            events.append(_event(
                change.kind,
                change.interface,
                change.current_ips[0],
            ))

    return tuple(events)
