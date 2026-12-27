"""Privacy-aware logical network radar view."""

from dataclasses import dataclass, replace, field

from .snapshot import NetworkSnapshot
from .device_intelligence import DeviceProfile
from .arp_parser import Neighbor
from .known_devices import valid_identity


MAX_RADAR_NODES = 64


@dataclass(frozen=True)
class RadarNode:
    ip: str
    interface: str
    is_gateway: bool = False
    alert_kind: str | None = None
    alert_level: str | None = None
    is_approved: bool = False
    trust_revision: int | None = None
    profile: DeviceProfile | None = field(default=None, repr=False)
    is_known: bool = False
    identity_conflict: bool = False


@dataclass(frozen=True)
class RadarView:
    nodes: tuple[RadarNode, ...]
    omitted_count: int = 0
    known_memory_available: bool = False


def build_radar_view(snapshot: NetworkSnapshot) -> RadarView:
    nodes = {}
    observed_macs = {}
    conflicts = set()

    for neighbor in snapshot.neighbors:
        key = (neighbor.interface, neighbor.ip)
        nodes[key] = False

        first_mac = observed_macs.setdefault(
            key, neighbor.mac
        )

        if first_mac != neighbor.mac:
            conflicts.add(key)

    for route in snapshot.routes:
        if route.gateway is not None:
            nodes[(route.interface, route.gateway)] = True

    ordered = sorted(
        nodes,
        key=lambda key: (not nodes[key], key[0], key[1]),
    )

    visible = ordered[:MAX_RADAR_NODES]

    return RadarView(
        nodes=tuple(
            RadarNode(
                ip,
                interface,
                nodes[(interface, ip)],
                identity_conflict=(interface, ip) in conflicts,
            )
            for interface, ip in visible
        ),
        omitted_count=len(ordered) - len(visible),
    )


def apply_radar_trust(view, registry):
    return replace(
        view,
        nodes=tuple(
            replace(
                node,
                trust_revision=registry.revision(
                    node.interface, node.ip
                ),
                is_approved=registry.is_approved(
                    node.interface, node.ip
                ),
            )
            for node in view.nodes
        ),
    )


def apply_device_intelligence(view, intelligence):
    return replace(
        view,
        nodes=tuple(
            replace(
                node,
                profile=intelligence.profile(
                    node.interface, node.ip
                ),
            )
            for node in view.nodes
        ),
    )



def radar_node_identity(node: RadarNode) -> Neighbor | None:
    profile = node.profile

    if (
        node.identity_conflict
        or profile is None
        or profile.identity_state != "OBSERVED"
        or profile.mac is None
    ):
        return None

    neighbor = Neighbor(
        node.ip,
        profile.mac,
        node.interface,
    )

    if not valid_identity(neighbor):
        return None

    return neighbor


def apply_known_devices(view, registry):
    nodes = []

    for node in view.nodes:
        identity = radar_node_identity(node)

        nodes.append(replace(
            node,
            is_known=(
                identity is not None
                and registry.is_known(identity)
            ),
        ))

    return replace(
        view,
        nodes=tuple(nodes),
        known_memory_available=getattr(
            registry, "available", True
        ),
    )
