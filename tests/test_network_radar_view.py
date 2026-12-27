from python.network_radar.arp_parser import Neighbor
from python.network_radar.route_parser import DefaultRoute
from python.network_radar.snapshot import NetworkSnapshot
from python.network_radar.radar_view import (
    RadarNode,
    build_radar_view,
    MAX_RADAR_NODES,
)


MAC = "aa:bb:cc:dd:ee:01"


def test_empty_view():
    view = build_radar_view(NetworkSnapshot((), (), 1.0))
    assert view.nodes == ()
    assert view.omitted_count == 0


def test_gateway_without_neighbor():
    route = DefaultRoute("eth0", "192.0.2.1", 100)
    view = build_radar_view(
        NetworkSnapshot((), (route,), 1.0)
    )
    assert view.nodes == (
        RadarNode("192.0.2.1", "eth0", True),
    )


def test_gateway_deduplication():
    neighbor = Neighbor("192.0.2.1", MAC, "eth0")
    route = DefaultRoute("eth0", neighbor.ip, 100)
    view = build_radar_view(
        NetworkSnapshot((neighbor,), (route,), 1.0)
    )
    assert len(view.nodes) == 1
    assert view.nodes[0].is_gateway


def test_interface_identity():
    neighbors = (
        Neighbor("192.0.2.1", MAC, "eth0"),
        Neighbor("192.0.2.1", MAC, "wlan0"),
    )
    view = build_radar_view(
        NetworkSnapshot(neighbors, (), 1.0)
    )
    assert len(view.nodes) == 2


def test_mac_privacy():
    neighbor = Neighbor("192.0.2.1", MAC, "eth0")
    view = build_radar_view(
        NetworkSnapshot((neighbor,), (), 1.0)
    )
    assert MAC not in repr(view)


def test_gateway_priority_and_limit():
    neighbors = tuple(
        Neighbor(f"192.0.2.{i}", MAC, "eth0")
        for i in range(1, MAX_RADAR_NODES + 2)
    )
    route = DefaultRoute("eth0", "198.51.100.1", 100)
    view = build_radar_view(
        NetworkSnapshot(neighbors, (route,), 1.0)
    )
    assert len(view.nodes) == MAX_RADAR_NODES
    assert view.nodes[0].is_gateway
    assert view.omitted_count == 2


def test_order_is_deterministic():
    a = Neighbor("192.0.2.1", MAC, "eth0")
    b = Neighbor("192.0.2.2", MAC, "eth0")
    first = build_radar_view(
        NetworkSnapshot((a, b), (), 1.0)
    )
    second = build_radar_view(
        NetworkSnapshot((b, a), (), 1.0)
    )
    assert first == second


def test_route_without_gateway():
    route = DefaultRoute("eth0", None, 100)
    view = build_radar_view(
        NetworkSnapshot((), (route,), 1.0)
    )
    assert view.nodes == ()


def test_identity_conflict_survives_alert_expiration():
    from python.network_radar.radar_alerts import (
        RADAR_ALERT_TTL,
        RadarAlertTracker,
        apply_radar_alerts,
    )

    a = Neighbor("192.0.2.1", MAC, "eth0")
    b = Neighbor(
        a.ip, "aa:bb:cc:dd:ee:02", a.interface
    )
    route = DefaultRoute("eth0", a.ip, 100)

    tracker = RadarAlertTracker()

    tracker.observe(({
        "source": "network_radar",
        "event": "ip_mac_conflict",
        "level": "MEDIUM",
        "detail": "eth0/192.0.2.1",
    },), 1.0)

    view = build_radar_view(
        NetworkSnapshot((a, b), (route,), 1.0)
    )

    marked = apply_radar_alerts(view, tracker.active(1.0))

    assert marked.nodes[0].identity_conflict
    assert marked.nodes[0].is_gateway
    assert marked.nodes[0].alert_level == "MEDIUM"

    now = 1.0 + RADAR_ALERT_TTL

    view = build_radar_view(
        NetworkSnapshot((a, b), (route,), now)
    )

    expired = apply_radar_alerts(view, tracker.active(now))

    assert expired.nodes[0].alert_level is None
    assert expired.nodes[0].identity_conflict
    assert a.mac not in repr(expired)
    assert b.mac not in repr(expired)

    resolved = build_radar_view(
        NetworkSnapshot((a,), (route,), now + 1.0)
    )

    assert not resolved.nodes[0].identity_conflict


def test_duplicate_identity_is_not_conflict():
    a = Neighbor("192.0.2.1", MAC, "eth0")

    view = build_radar_view(
        NetworkSnapshot((a, a), (), 1.0)
    )

    assert len(view.nodes) == 1
    assert not view.nodes[0].identity_conflict


def test_conflict_is_scoped_to_interface():
    a = Neighbor("192.0.2.1", MAC, "eth0")
    b = Neighbor(a.ip, "aa:bb:cc:dd:ee:02", "eth0")
    c = Neighbor(a.ip, MAC, "wlan0")

    view = build_radar_view(
        NetworkSnapshot((a, b, c), (), 1.0)
    )

    nodes = {
        node.interface: node
        for node in view.nodes
    }

    assert nodes["eth0"].identity_conflict
    assert not nodes["wlan0"].identity_conflict
