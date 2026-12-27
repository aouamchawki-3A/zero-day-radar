"""Bounded, short-lived visual network alerts."""

from collections import OrderedDict
from dataclasses import dataclass, replace
from ipaddress import IPv4Address


RADAR_ALERT_TTL = 60.0
MAX_RADAR_ALERTS = 256

ALERT_KINDS = {
    "mac_changed",
    "ip_mac_conflict",
    "gateway_mac_changed",
}


@dataclass(frozen=True)
class RadarAlert:
    kind: str
    level: str
    observed_at: float


class RadarAlertTracker:

    def __init__(self):
        self._alerts = OrderedDict()

    def observe(self, events, now):
        self.prune(now)

        for event in events:
            if not isinstance(event, dict):
                continue

            if event.get("source") != "network_radar":
                continue

            kind = event.get("event")
            level = event.get("level")
            detail = event.get("detail")

            if not isinstance(kind, str) or kind not in ALERT_KINDS:
                continue

            if level not in ("MEDIUM", "HIGH", "CRITICAL"):
                continue

            if not isinstance(detail, str):
                continue

            interface, separator, ip = detail.rpartition("/")

            if not separator or not interface:
                continue

            try:
                ip = str(IPv4Address(ip))
            except ValueError:
                continue

            key = (interface, ip)

            self._alerts.pop(key, None)
            self._alerts[key] = RadarAlert(kind, level, now)

            while len(self._alerts) > MAX_RADAR_ALERTS:
                self._alerts.popitem(last=False)

    def prune(self, now):
        expired = [
            key for key, alert in self._alerts.items()
            if now - alert.observed_at >= RADAR_ALERT_TTL
        ]

        for key in expired:
            self._alerts.pop(key, None)

    def active(self, now):
        self.prune(now)
        return dict(self._alerts)

    def clear(self):
        self._alerts.clear()



def apply_radar_alerts(view, alerts):
    nodes = []

    for node in view.nodes:
        alert = alerts.get((node.interface, node.ip))

        kind = alert.kind if alert else None
        level = alert.level if alert else None

        if node.alert_kind == kind and node.alert_level == level:
            nodes.append(node)
        else:
            nodes.append(replace(
                node,
                alert_kind=kind,
                alert_level=level,
            ))

    return replace(view, nodes=tuple(nodes))
