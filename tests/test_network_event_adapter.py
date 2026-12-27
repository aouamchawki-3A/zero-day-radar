import pytest

from python.network_radar.arp_parser import Neighbor
from python.network_radar.route_parser import DefaultRoute
from python.network_radar.snapshot import NetworkSnapshot
from python.network_radar.neighbor_detector import NeighborChange
from python.network_radar.gateway_detector import GatewayChange
from python.network_radar.detection_engine import (
    NetworkChanges,
    detect_network_changes,
)
from python.network_radar.event_adapter import network_risk_events

IP = "192.0.2.1"
OLD_MAC = "aa:bb:cc:dd:ee:01"
NEW_MAC = "aa:bb:cc:dd:ee:02"


@pytest.mark.parametrize("kind", ["mac_changed", "ip_mac_conflict"])
def test_neighbor_risk_event(kind):
    change = NeighborChange(
        kind, "eth0", IP, (OLD_MAC,), (NEW_MAC,)
    )
    assert network_risk_events(NetworkChanges((change,), ())) == (
        {
            "source": "network_radar",
            "event": kind,
            "level": "MEDIUM",
            "detail": "eth0/192.0.2.1",
        },
    )


def test_gateway_mac_event():
    change = GatewayChange(
        "gateway_mac_changed", "eth0",
        (IP,), (IP,), (OLD_MAC,), (NEW_MAC,)
    )
    result = network_risk_events(NetworkChanges((), (change,)))
    assert result[0]["event"] == "gateway_mac_changed"
    assert result[0]["level"] == "MEDIUM"


def test_new_neighbor_not_scored():
    change = NeighborChange(
        "new_neighbor", "eth0", IP, (), (NEW_MAC,)
    )
    assert network_risk_events(NetworkChanges((change,), ())) == ()


@pytest.mark.parametrize("kind", [
    "gateway_ip_changed",
    "gateway_candidates_changed",
])
def test_gateway_information_not_scored(kind):
    change = GatewayChange(
        kind, "eth0", (IP,), ("192.0.2.2",)
    )
    assert network_risk_events(NetworkChanges((), (change,))) == ()


def test_empty_changes():
    assert network_risk_events(NetworkChanges((), ())) == ()


@pytest.mark.parametrize("old,new", [
    ((), ()),
    ((IP,), ("192.0.2.2",)),
    ((IP, "192.0.2.2"), (IP, "192.0.2.2")),
])
def test_invalid_gateway_change(old, new):
    change = GatewayChange(
        "gateway_mac_changed", "eth0", old, new
    )
    with pytest.raises(ValueError):
        network_risk_events(NetworkChanges((), (change,)))


def test_mac_privacy():
    change = NeighborChange(
        "mac_changed", "eth0", IP, (OLD_MAC,), (NEW_MAC,)
    )
    result = str(network_risk_events(NetworkChanges((change,), ())))
    assert OLD_MAC not in result
    assert NEW_MAC not in result


def test_gateway_deduplication():
    route = DefaultRoute("eth0", IP, 100)

    before = NetworkSnapshot(
        (Neighbor(IP, OLD_MAC, "eth0"),), (route,), 1.0
    )
    after = NetworkSnapshot(
        (Neighbor(IP, NEW_MAC, "eth0"),), (route,), 2.0
    )

    changes = detect_network_changes(before, after)
    events = network_risk_events(changes)

    assert len(events) == 1
    assert events[0]["event"] == "gateway_mac_changed"
