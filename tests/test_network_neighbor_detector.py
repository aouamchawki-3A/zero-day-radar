from python.network_radar.arp_parser import Neighbor
from python.network_radar.neighbor_detector import (
    NeighborChange,
    compare_neighbors,
)

A = Neighbor("192.0.2.1", "aa:bb:cc:dd:ee:01", "eth0")
B = Neighbor("192.0.2.1", "aa:bb:cc:dd:ee:02", "eth0")
C = Neighbor("192.0.2.2", A.mac, "eth0")


def test_initial_snapshot():
    assert compare_neighbors(None, (A,)) == ()


def test_initial_conflict():
    result = compare_neighbors(None, (A, B))
    assert result[0].kind == "ip_mac_conflict"


def test_new_neighbor():
    result = compare_neighbors((), (A,))
    assert result == (
        NeighborChange(
            "new_neighbor", "eth0", A.ip, (), (A.mac,)
        ),
    )


def test_unchanged_neighbor():
    assert compare_neighbors((A,), (A,)) == ()


def test_mac_changed():
    result = compare_neighbors((A,), (B,))
    assert result == (
        NeighborChange(
            "mac_changed", "eth0", A.ip, (A.mac,), (B.mac,)
        ),
    )


def test_missing_neighbor():
    assert compare_neighbors((A,), ()) == ()


def test_new_conflict():
    result = compare_neighbors((A,), (A, B))
    assert result[0].kind == "ip_mac_conflict"
    assert result[0].current_macs == (A.mac, B.mac)


def test_persistent_conflict():
    assert compare_neighbors((A, B), (B, A)) == ()


def test_conflict_resolution():
    assert compare_neighbors((A, B), (A,)) == ()


def test_interface_isolation():
    other = Neighbor(A.ip, B.mac, "wlan0")
    result = compare_neighbors((A,), (A, other))
    assert len(result) == 1
    assert result[0].kind == "new_neighbor"
    assert result[0].interface == "wlan0"


def test_duplicate_records():
    assert compare_neighbors((A,), (A, A)) == ()


def test_deterministic_order():
    assert compare_neighbors((), (A, C)) == compare_neighbors((), (C, A))


def test_empty_snapshots():
    assert compare_neighbors((), ()) == ()


def test_same_mac_new_ip():
    result = compare_neighbors((A,), (C,))
    assert result[0].kind == "new_neighbor"
