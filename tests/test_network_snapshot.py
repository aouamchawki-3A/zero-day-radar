import pytest

from types import SimpleNamespace
from python.network_radar import snapshot
from python.network_radar.route_parser import DefaultRoute

ARP_HEADER = "IP address HW type Flags HW address Mask Device\n"
ROUTE_HEADER = (
    "Iface Destination Gateway Flags RefCnt Use "
    "Metric Mask MTU Window IRTT\n"
)


@pytest.fixture
def paths(tmp_path):
    arp = tmp_path / "arp"
    route = tmp_path / "route"

    arp.write_text(
        ARP_HEADER +
        "192.0.2.1 0x1 0x2 aa:bb:cc:dd:ee:01 * eth0\n"
    )
    route.write_text(
        ROUTE_HEADER +
        "eth0 00000000 010200C0 0003 0 0 100 00000000 0 0 0\n"
    )
    return arp, route


def test_valid_snapshot(paths, monkeypatch):
    monkeypatch.setattr(
        snapshot, "time",
        SimpleNamespace(monotonic=lambda: 42.0)
    )
    result = snapshot.capture_network_snapshot(*paths)
    assert len(result.neighbors) == 1
    assert len(result.routes) == 1
    assert result.monotonic_time == 42.0


def test_empty_snapshot(paths):
    arp, route = paths
    arp.write_text(ARP_HEADER)
    route.write_text(ROUTE_HEADER)

    result = snapshot.capture_network_snapshot(*paths)
    assert result.neighbors == ()
    assert result.routes == ()


@pytest.mark.parametrize("index", [0, 1])
def test_missing_source(paths, index):
    paths[index].unlink()
    with pytest.raises(FileNotFoundError):
        snapshot.capture_network_snapshot(*paths)


@pytest.mark.parametrize("index", [0, 1])
def test_invalid_source(paths, index):
    paths[index].write_text("invalid data")
    with pytest.raises(ValueError):
        snapshot.capture_network_snapshot(*paths)


def test_route_changed(monkeypatch, paths):
    routes = iter([
        (DefaultRoute("eth0", "192.0.2.1", 100),),
        (DefaultRoute("eth0", "192.0.2.2", 100),),
    ])
    monkeypatch.setattr(
        snapshot, "read_default_routes", lambda _: next(routes)
    )
    with pytest.raises(snapshot.SnapshotChangedError):
        snapshot.capture_network_snapshot(*paths)


def test_collection_order(monkeypatch, paths):
    calls = []

    def routes(_):
        calls.append("route")
        return ()

    def neighbors(_):
        calls.append("arp")
        return ()

    monkeypatch.setattr(snapshot, "read_default_routes", routes)
    monkeypatch.setattr(snapshot, "read_arp_table", neighbors)

    snapshot.capture_network_snapshot(*paths)

    assert calls == ["route", "arp", "route"]


def test_second_route_read_failed(monkeypatch, paths):
    calls = []

    def routes(_):
        calls.append(1)
        if len(calls) == 2:
            raise OSError("Read failed")
        return ()

    monkeypatch.setattr(snapshot, "read_default_routes", routes)

    with pytest.raises(OSError):
        snapshot.capture_network_snapshot(*paths)
