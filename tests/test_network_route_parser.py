import sys
from ipaddress import IPv4Address

import pytest

from python.network_radar.route_parser import (
    DefaultRoute,
    parse_default_routes,
)

HEADER = (
    "Iface Destination Gateway Flags RefCnt Use "
    "Metric Mask MTU Window IRTT\n"
)


def row(interface="eth0", gateway="192.0.2.1",
        flags="0003", metric=100,
        destination="00000000", mask="00000000"):

    address = gateway or "0.0.0.0"
    encoded = int.from_bytes(
        IPv4Address(address).packed, sys.byteorder
    )

    return (
        f"{interface} {destination} {encoded:08X} "
        f"{flags} 0 0 {metric} {mask} 0 0 0\n"
    )


def test_valid_gateway():
    assert parse_default_routes(HEADER + row()) == (
        DefaultRoute("eth0", "192.0.2.1", 100),
    )


def test_multiple_routes():
    text = HEADER + row(metric=600) + row(
        interface="wlan0", metric=100
    )
    result = parse_default_routes(text)
    assert [r.metric for r in result] == [100, 600]


def test_equal_metrics():
    text = HEADER + row() + row(interface="wlan0")
    assert len(parse_default_routes(text)) == 2


def test_on_link_route():
    text = HEADER + row(gateway=None, flags="0001")
    assert parse_default_routes(text)[0].gateway is None


def test_non_default_route():
    text = HEADER + row(destination="00000001")
    assert parse_default_routes(text) == ()


def test_inactive_route():
    assert parse_default_routes(HEADER + row(flags="0002")) == ()


def test_rejected_route():
    assert parse_default_routes(HEADER + row(flags="0203")) == ()


def test_duplicate_route():
    assert len(parse_default_routes(HEADER + row() * 2)) == 1


def test_empty_table():
    assert parse_default_routes(HEADER) == ()


@pytest.mark.parametrize("text", ["", "invalid header"])
def test_invalid_header(text):
    with pytest.raises(ValueError):
        parse_default_routes(text)


@pytest.mark.parametrize("data", [
    "invalid row",
    row(destination="ZZZZZZZZ"),
    row(flags="invalid"),
    row(metric=-1),
    row(metric=4294967296),
    row(gateway=None),
    row(flags="0001"),
    row(interface="bad/interface"),
])
def test_invalid_route(data):
    with pytest.raises(ValueError):
        parse_default_routes(HEADER + data)
