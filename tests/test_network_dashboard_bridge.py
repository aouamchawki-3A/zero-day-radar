import pytest

from threading import Event
from python.network_radar.arp_parser import Neighbor
from python.network_radar.route_parser import DefaultRoute
from python.network_radar.snapshot import NetworkSnapshot
from python.network_radar.monitor import PollResult
from python.network_radar.neighbor_detector import NeighborChange
from python.network_radar.detection_engine import NetworkChanges
from python.network_radar.dashboard_bridge import (
    summarize_poll,
    run_network_bridge,
    MAX_RISK_EVENTS_PER_POLL,
)

A = Neighbor("192.0.2.1", "aa:bb:cc:dd:ee:01", "eth0")
R = DefaultRoute("eth0", A.ip, 100)
SNAP = NetworkSnapshot((A,), (R,), 1.0)
EMPTY = NetworkChanges((), ())

CHANGE = NeighborChange(
    "mac_changed", "eth0", A.ip,
    (A.mac,), ("aa:bb:cc:dd:ee:02",)
)


def test_ready_summary():
    result = summarize_poll(PollResult(
        "READY", SNAP, NetworkChanges((CHANGE,), ())
    ))
    assert result.neighbor_count == 1
    assert result.route_count == 1
    assert len(result.risk_events) == 1
    assert result.dropped_events == 0


@pytest.mark.parametrize("status", ["ERROR", "RETRY"])
def test_failed_poll_summary(status):
    result = summarize_poll(PollResult(status, reason="test"))
    assert result.status == status
    assert result.neighbor_count is None
    assert result.route_count is None
    assert result.risk_events == ()


@pytest.mark.parametrize("result", [
    PollResult("READY", None, EMPTY),
    PollResult("READY", SNAP, None),
])
def test_incomplete_ready(result):
    with pytest.raises(ValueError):
        summarize_poll(result)


def test_event_limit():
    changes = tuple(
        NeighborChange(
            "mac_changed", "eth0", f"192.0.2.{i}",
            (A.mac,), ("aa:bb:cc:dd:ee:02",)
        )
        for i in range(1, MAX_RISK_EVENTS_PER_POLL + 2)
    )
    result = summarize_poll(PollResult(
        "READY", SNAP, NetworkChanges(changes, ())
    ))
    assert len(result.risk_events) == MAX_RISK_EVENTS_PER_POLL
    assert result.dropped_events == 1


def test_mac_privacy():
    result = summarize_poll(PollResult(
        "READY", SNAP, NetworkChanges((CHANGE,), ())
    ))
    assert A.mac not in repr(result)
    assert "aa:bb:cc:dd:ee:02" not in repr(result)


def test_bridge_messages():
    stop = Event()
    messages = []

    def runner(event, on_result, on_heartbeat):
        on_result(PollResult("READY", SNAP, EMPTY))
        on_heartbeat(42.0)
        event.set()

    run_network_bridge(stop, messages.append, 7, runner)

    assert len(messages) == 2
    assert messages[0][:2] == (7, "network_result")
    assert messages[1] == (7, "network_heartbeat", 42.0)


def test_unexpected_sensor_exit():
    messages = []
    run_network_bridge(
        Event(), messages.append, 7,
        lambda *args, **kwargs: None,
    )
    assert messages == [(7, "network_error", "sensor_exited")]


def test_sensor_exception():
    messages = []

    def runner(*args, **kwargs):
        raise RuntimeError("private information")

    run_network_bridge(Event(), messages.append, 7, runner)
    assert messages == [(7, "network_error", "sensor_failed")]


def test_stop_suppresses_messages():
    stop = Event()
    messages = []

    def runner(event, on_result, on_heartbeat):
        event.set()
        on_result(PollResult("READY", SNAP, EMPTY))
        on_heartbeat(42.0)

    run_network_bridge(stop, messages.append, 7, runner)
    assert messages == []


def test_bad_poll_reported():
    messages = []

    def runner(event, on_result, on_heartbeat):
        on_result(PollResult("READY"))

    run_network_bridge(Event(), messages.append, 7, runner)
    assert messages == [(7, "network_error", "sensor_failed")]


def test_pre_stopped_bridge():
    stop = Event()
    stop.set()
    messages = []

    run_network_bridge(
        stop, messages.append, 7,
        lambda *args, **kwargs: None,
    )
    assert messages == []


def test_ready_radar_view():
    result = summarize_poll(
        PollResult("READY", SNAP, EMPTY)
    )
    assert result.radar_view is not None
    assert len(result.radar_view.nodes) == 1
    node = result.radar_view.nodes[0]
    assert node.ip == A.ip
    assert node.interface == A.interface
    assert node.is_gateway


@pytest.mark.parametrize("status", ["ERROR", "RETRY"])
def test_failed_radar_view(status):
    result = summarize_poll(
        PollResult(status, reason="test")
    )
    assert result.radar_view is None


def test_radar_view_repr_privacy():
    result = summarize_poll(
        PollResult("READY", SNAP, EMPTY)
    )
    assert A.ip not in repr(result)
    assert A.mac not in repr(result)


def test_radar_view_bridge_delivery():
    messages = []

    def runner(event, on_result, on_heartbeat):
        on_result(PollResult("READY", SNAP, EMPTY))
        event.set()

    run_network_bridge(
        Event(), messages.append, 7, runner
    )

    assert messages[0][2].radar_view.nodes[0].ip == A.ip


def test_trust_observations():
    result = summarize_poll(PollResult("READY", SNAP, EMPTY))
    assert result.trust_neighbors == (A,)
    assert A.mac not in repr(result)


@pytest.mark.parametrize("status", ["ERROR", "RETRY"])
def test_failed_trust_observations(status):
    result = summarize_poll(PollResult(status))
    assert result.trust_neighbors == ()


def test_conflicting_trust_observations():
    from python.network_radar.device_trust import DeviceTrustRegistry

    neighbors = (
        A,
        Neighbor(A.ip, "aa:bb:cc:dd:ee:02", A.interface),
        Neighbor(A.ip, "aa:bb:cc:dd:ee:03", A.interface),
    )

    snapshot = NetworkSnapshot(neighbors, (R,), 2.0)
    result = summarize_poll(PollResult("READY", snapshot, EMPTY))

    assert len(result.trust_neighbors) == 2

    registry = DeviceTrustRegistry()
    registry.update(result.trust_neighbors)

    assert not registry.approve(A.interface, A.ip)
    assert all(n.mac not in repr(result) for n in neighbors)


def test_matching_reachability():
    other = Neighbor(
        A.ip, "aa:bb:cc:dd:ee:02", A.interface
    )

    result = summarize_poll(
        PollResult("READY", SNAP, EMPTY),
        lambda: {A: "STALE", other: "REACHABLE"},
    )

    assert result.reachability == ((A, "STALE"),)
    assert A.mac not in repr(result)


def test_optional_reader_failure():
    def reader():
        raise OSError("Unavailable")

    result = summarize_poll(
        PollResult("READY", SNAP, NetworkChanges((CHANGE,), ())),
        reader,
    )

    assert result.status == "READY"
    assert len(result.risk_events) == 1
    assert result.reachability == ()


def test_failed_poll_skips_state_reader():
    calls = []

    result = summarize_poll(
        PollResult("ERROR"),
        lambda: calls.append(True),
    )

    assert calls == []
    assert result.reachability == ()


def test_bridge_reachability_delivery():
    messages = []

    def runner(event, on_result, on_heartbeat):
        on_result(PollResult("READY", SNAP, EMPTY))
        event.set()

    run_network_bridge(
        Event(), messages.append, 7, runner,
        state_reader=lambda: {A: "REACHABLE"},
    )

    assert messages[0][2].reachability == ((A, "REACHABLE"),)


@pytest.mark.parametrize("neighbor_count", [
    2,
    MAX_RISK_EVENTS_PER_POLL - 1,
    MAX_RISK_EVENTS_PER_POLL,
    MAX_RISK_EVENTS_PER_POLL + 1,
])
def test_gateway_priority_under_event_limit(neighbor_count):
    from python.network_radar.gateway_detector import GatewayChange

    neighbors = tuple(
        NeighborChange(
            "mac_changed", "eth0", f"192.0.2.{i}",
            (A.mac,), ("aa:bb:cc:dd:ee:02",)
        )
        for i in range(2, neighbor_count + 2)
    )

    gateway = GatewayChange(
        "gateway_mac_changed", A.interface,
        (A.ip,), (A.ip,),
        (A.mac,), ("aa:bb:cc:dd:ee:02",)
    )

    result = summarize_poll(PollResult(
        "READY", SNAP,
        NetworkChanges(neighbors, (gateway,))
    ))

    total = neighbor_count + 1
    limit = MAX_RISK_EVENTS_PER_POLL

    assert len(result.risk_events) == min(total, limit)
    assert result.dropped_events == max(0, total - limit)

    gateway_events = [
        event for event in result.risk_events
        if event["event"] == "gateway_mac_changed"
    ]

    assert len(gateway_events) == 1
    assert gateway_events[0]["level"] == "MEDIUM"

    if total > limit:
        assert result.risk_events[0] == gateway_events[0]
    else:
        assert result.risk_events[-1] == gateway_events[0]
