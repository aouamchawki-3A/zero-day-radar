import pytest

from python.network_radar.arp_parser import Neighbor
from python.network_radar.route_parser import DefaultRoute
from python.network_radar.snapshot import NetworkSnapshot
from python.network_radar.gateway_detector import (
    GatewayChange,
    compare_gateways,
)

R1 = DefaultRoute("eth0", "192.0.2.1", 100)
R2 = DefaultRoute("eth0", "192.0.2.2", 100)

A = Neighbor("192.0.2.1", "aa:bb:cc:dd:ee:01", "eth0")
B = Neighbor("192.0.2.1", "aa:bb:cc:dd:ee:02", "eth0")


def snap(routes=(R1,), neighbors=(A,)):
    return NetworkSnapshot(neighbors, routes, 1.0)


def test_initial_snapshot():
    assert compare_gateways(None, snap()) == ()


def test_unchanged_gateway():
    assert compare_gateways(snap(), snap()) == ()


def test_gateway_ip_changed():
    result = compare_gateways(snap(), snap((R2,)))
    assert result == (
        GatewayChange(
            "gateway_ip_changed", "eth0",
            ("192.0.2.1",), ("192.0.2.2",)
        ),
    )


def test_gateway_mac_changed():
    result = compare_gateways(
        snap(), snap(neighbors=(B,))
    )
    assert result[0].kind == "gateway_mac_changed"
    assert result[0].previous_macs == (A.mac,)
    assert result[0].current_macs == (B.mac,)


def test_metric_changed():
    route = DefaultRoute("eth0", R1.gateway, 600)
    assert compare_gateways(snap(), snap((route,))) == ()


def test_gateway_removed():
    result = compare_gateways(snap(), snap(()))
    assert result[0].kind == "gateway_candidates_changed"


def test_gateway_added():
    result = compare_gateways(snap(()), snap())
    assert result[0].kind == "gateway_candidates_changed"


def test_interface_switch():
    route = DefaultRoute("wlan0", R1.gateway, 100)
    result = compare_gateways(snap(), snap((route,)))
    assert len(result) == 2
    assert all(
        e.kind == "gateway_candidates_changed" for e in result
    )


@pytest.mark.parametrize("before,after", [
    ((), (A,)),
    ((A,), ()),
])
def test_missing_mac(before, after):
    assert compare_gateways(
        snap(neighbors=before),
        snap(neighbors=after)
    ) == ()


@pytest.mark.parametrize("before,after", [
    ((A, B), (A,)),
    ((A,), (A, B)),
])
def test_ambiguous_mac(before, after):
    assert compare_gateways(
        snap(neighbors=before),
        snap(neighbors=after)
    ) == ()


def test_multiple_gateways():
    result = compare_gateways(snap(), snap((R1, R2)))
    assert result[0].kind == "gateway_candidates_changed"


def test_on_link_route():
    route = DefaultRoute("tun0", None, 100)
    assert compare_gateways(
        snap(()), snap((route,))
    ) == ()


def test_unrelated_neighbor():
    other = Neighbor("192.0.2.3", B.mac, "eth0")
    assert compare_gateways(
        snap(), snap(neighbors=(A, other))
    ) == ()


def test_candidate_and_mac_change():
    result = compare_gateways(
        snap(),
        snap((R1, R2), (B,))
    )
    assert [e.kind for e in result] == [
        "gateway_candidates_changed",
        "gateway_mac_changed",
    ]
