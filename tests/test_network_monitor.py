import pytest

from python.network_radar.arp_parser import Neighbor
from python.network_radar.snapshot import (
    NetworkSnapshot,
    SnapshotChangedError,
)
from python.network_radar.monitor import NetworkMonitor

A = Neighbor("192.0.2.1", "aa:bb:cc:dd:ee:01", "eth0")
B = Neighbor("192.0.2.1", "aa:bb:cc:dd:ee:02", "eth0")


def snap(timestamp, neighbors=(A,)):
    return NetworkSnapshot(neighbors, (), timestamp)


def sequence(*items):
    iterator = iter(items)

    def capture():
        item = next(iterator)
        if isinstance(item, BaseException):
            raise item
        return item

    return capture


def test_first_poll():
    monitor = NetworkMonitor(sequence(snap(1.0)))
    assert monitor.last_snapshot is None
    result = monitor.poll()
    assert result.status == "READY"
    assert result.changes.neighbors == ()
    assert monitor.last_snapshot == result.snapshot


def test_change_and_no_repeat():
    monitor = NetworkMonitor(sequence(
        snap(1.0), snap(2.0, (B,)), snap(3.0, (B,))
    ))
    monitor.poll()
    assert monitor.poll().changes.neighbors[0].kind == "mac_changed"
    assert monitor.poll().changes.neighbors == ()


def test_recovery_after_error():
    old = snap(1.0)
    monitor = NetworkMonitor(sequence(
        old, OSError("failure"), snap(3.0, (B,))
    ))
    monitor.poll()
    result = monitor.poll()
    assert result.status == "ERROR"
    assert result.snapshot is None
    assert result.changes is None
    assert monitor.last_snapshot == old
    assert monitor.poll().changes.neighbors[0].kind == "mac_changed"


def test_retry_preserves_baseline():
    old = snap(1.0)
    monitor = NetworkMonitor(sequence(
        old, SnapshotChangedError("route changed")
    ))
    monitor.poll()
    assert monitor.poll().status == "RETRY"
    assert monitor.last_snapshot == old


def test_error_details_not_exposed():
    monitor = NetworkMonitor(sequence(
        ValueError("private network information")
    ))
    assert monitor.poll().reason == "network_read_failed"


def test_invalid_snapshot():
    monitor = NetworkMonitor(sequence(None))
    assert monitor.poll().reason == "invalid_snapshot"


@pytest.mark.parametrize("timestamp", [
    float("nan"), float("inf"), float("-inf")
])
def test_invalid_timestamp(timestamp):
    monitor = NetworkMonitor(sequence(snap(timestamp)))
    assert monitor.poll().reason == "invalid_timestamp"


@pytest.mark.parametrize("timestamp", [1.0, 0.5])
def test_stale_snapshot(timestamp):
    old = snap(1.0)
    monitor = NetworkMonitor(sequence(old, snap(timestamp, (B,))))
    monitor.poll()
    assert monitor.poll().reason == "stale_snapshot"
    assert monitor.last_snapshot == old


def test_unexpected_error_propagates():
    monitor = NetworkMonitor(sequence(RuntimeError("unexpected")))
    with pytest.raises(RuntimeError):
        monitor.poll()


def test_initial_error():
    monitor = NetworkMonitor(sequence(OSError("failure")))
    assert monitor.poll().status == "ERROR"
    assert monitor.last_snapshot is None


def test_valid_empty_snapshot():
    monitor = NetworkMonitor(sequence(snap(1.0, ())))
    assert monitor.poll().status == "READY"
