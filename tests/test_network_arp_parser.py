import pytest

from python.network_radar.arp_parser import Neighbor, parse_arp_table


HEADER = "IP address HW type Flags HW address Mask Device\n"
VALID = "192.0.2.1 0x1 0x2 AA:BB:CC:DD:EE:01 * eth0"


def test_valid_neighbor():
    assert parse_arp_table(HEADER + VALID) == (
        Neighbor("192.0.2.1", "aa:bb:cc:dd:ee:01", "eth0"),
    )


def test_empty_table():
    assert parse_arp_table(HEADER) == ()


def test_duplicate_neighbor():
    assert len(parse_arp_table(HEADER + VALID + "\n" + VALID)) == 1


@pytest.mark.parametrize("row", [
    "192.0.2.1 0x1 0x0 00:00:00:00:00:00 * eth0",
    "192.0.2.1 0x1 0x2 00:00:00:00:00:00 * eth0",
    "192.0.2.1 0x1 0x2 FF:FF:FF:FF:FF:FF * eth0",
    "192.0.2.1 0x2 0x2 AA:BB:CC:DD:EE:01 * eth0",
])
def test_ignored_neighbor(row):
    assert parse_arp_table(HEADER + row) == ()


@pytest.mark.parametrize("row", [
    "invalid row",
    "999.0.0.1 0x1 0x2 AA:BB:CC:DD:EE:01 * eth0",
    "192.0.2.1 0x1 0x2 invalid-mac * eth0",
    "192.0.2.1 0x1 invalid AA:BB:CC:DD:EE:01 * eth0",
    "192.0.2.1 0x1 0x2 AA:BB:CC:DD:EE:01 * bad/interface",
])
def test_invalid_neighbor(row):
    with pytest.raises(ValueError):
        parse_arp_table(HEADER + row)


@pytest.mark.parametrize("text", ["", "invalid header"])
def test_invalid_header(text):
    with pytest.raises(ValueError):
        parse_arp_table(text)


def test_different_mac_same_ip():
    other = VALID.replace("EE:01", "EE:02")
    assert len(parse_arp_table(HEADER + VALID + "\n" + other)) == 2
