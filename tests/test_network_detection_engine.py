from python.network_radar.arp_parser import Neighbor
from python.network_radar.route_parser import DefaultRoute
from python.network_radar.snapshot import NetworkSnapshot
from python.network_radar.detection_engine import (
    NetworkChanges,
    detect_network_changes,
)

A = Neighbor("192.0.2.1", "aa:bb:cc:dd:ee:01", "eth0")
B = Neighbor("192.0.2.1", "aa:bb:cc:dd:ee:02", "eth0")

C = Neighbor("192.0.2.2", "aa:bb:cc:dd:ee:03", "eth0")
D = Neighbor("192.0.2.2", "aa:bb:cc:dd:ee:04", "eth0")

R = DefaultRoute("eth0", A.ip, 100)


def snap(neighbors=(A,), routes=(R,)):
    return NetworkSnapshot(neighbors, routes, 1.0)


def test_initial_snapshot():
    assert detect_network_changes(None, snap()) == NetworkChanges((), ())


def test_initial_conflict():
    result = detect_network_changes(None, snap((A, B)))
    assert result.neighbors[0].kind == "ip_mac_conflict"
    assert result.gateways == ()


def test_unchanged_snapshot():
    assert detect_network_changes(snap(), snap()) == NetworkChanges((), ())


def test_regular_mac_change():
    result = detect_network_changes(
        snap((A, C)),
        snap((A, D)),
    )
    assert result.neighbors[0].kind == "mac_changed"
    assert result.gateways == ()


def test_gateway_mac_deduplication():
    result = detect_network_changes(snap(), snap((B,)))
    assert result.neighbors == ()
    assert len(result.gateways) == 1
    assert result.gateways[0].kind == "gateway_mac_changed"


def test_independent_mac_changes():
    result = detect_network_changes(
        snap((A, C)),
        snap((B, D)),
    )
    assert len(result.neighbors) == 1
    assert result.neighbors[0].ip == C.ip
    assert len(result.gateways) == 1


def test_gateway_ip_change():
    route = DefaultRoute("eth0", C.ip, 100)
    result = detect_network_changes(
        snap(), snap((C,), (route,))
    )
    assert result.gateways[0].kind == "gateway_ip_changed"
    assert result.neighbors[0].kind == "new_neighbor"


def test_gateway_conflict_preserved():
    result = detect_network_changes(snap(), snap((A, B)))
    assert result.neighbors[0].kind == "ip_mac_conflict"
    assert result.gateways == ()


def test_new_gateway_preserves_mac_change():
    result = detect_network_changes(
        snap((A,), ()),
        snap((B,), (R,)),
    )
    assert result.neighbors[0].kind == "mac_changed"
    assert result.gateways[0].kind == "gateway_candidates_changed"


def test_interface_isolation():
    old = Neighbor(A.ip, A.mac, "wlan0")
    new = Neighbor(A.ip, B.mac, "wlan0")

    result = detect_network_changes(
        snap((A, old)),
        snap((B, new)),
    )
    assert len(result.neighbors) == 1
    assert result.neighbors[0].interface == "wlan0"
    assert len(result.gateways) == 1
