"""Thread-safe network sensor messages for the dashboard."""

from dataclasses import dataclass, field
from threading import Event

from .arp_parser import Neighbor
from .neighbor_state import VALID_STATES
from .monitor import PollResult
from .event_adapter import network_risk_events
from .sensor_loop import run_network_monitor
from .radar_view import RadarView, build_radar_view


MAX_RISK_EVENTS_PER_POLL = 64


@dataclass(frozen=True)
class NetworkUpdate:
    status: str
    reason: str
    neighbor_count: int | None
    route_count: int | None
    risk_events: tuple[dict[str, str], ...] = ()
    dropped_events: int = 0
    radar_view: RadarView | None = field(default=None, repr=False)
    trust_neighbors: tuple[Neighbor, ...] = field(default=(), repr=False)
    observed_at: float | None = None
    reachability: tuple[tuple[Neighbor, str], ...] = field(default=(), repr=False)


def summarize_poll(result: PollResult, state_reader=None) -> NetworkUpdate:

    if result.status != "READY":
        return NetworkUpdate(
            result.status, result.reason, None, None
        )

    if result.snapshot is None or result.changes is None:
        raise ValueError("Incomplete network poll result")

    events = network_risk_events(result.changes)

    if len(events) > MAX_RISK_EVENTS_PER_POLL:
        events = tuple(sorted(
            events,
            key=lambda event: (
                event["event"] != "gateway_mac_changed"
            ),
        ))

    view = build_radar_view(result.snapshot)

    groups = {
        (node.interface, node.ip): set()
        for node in view.nodes
    }

    for neighbor in result.snapshot.neighbors:
        group = groups.get((neighbor.interface, neighbor.ip))

        if group is not None and len(group) < 2:
            group.add(neighbor)

    observations = tuple(
        neighbor
        for group in groups.values()
        for neighbor in sorted(group, key=lambda item: item.mac)
    )

    try:
        states = state_reader() if state_reader is not None else {}
    except Exception:
        states = {}

    if not isinstance(states, dict):
        states = {}

    reachability = tuple(
        (neighbor, state)
        for neighbor in observations
        if isinstance((state := states.get(neighbor)), str)
        and state in VALID_STATES
    )

    return NetworkUpdate(
        status=result.status,
        reason="",
        neighbor_count=len(result.snapshot.neighbors),
        route_count=len(result.snapshot.routes),
        risk_events=events[:MAX_RISK_EVENTS_PER_POLL],
        dropped_events=max(
            0, len(events) - MAX_RISK_EVENTS_PER_POLL
        ),
        radar_view=view,
        trust_neighbors=observations,
        observed_at=result.snapshot.monotonic_time,
        reachability=reachability,
    )


def run_network_bridge(
    stop_event: Event,
    emit,
    session_id: int,
    runner=run_network_monitor,
    state_reader=None,
):

    def send(kind, payload):
        if not stop_event.is_set():
            emit((session_id, kind, payload))

    def on_result(result):
        if not stop_event.is_set():
            send("network_result", summarize_poll(result, state_reader))

    def on_heartbeat(timestamp):
        send("network_heartbeat", timestamp)

    try:
        runner(
            stop_event,
            on_result,
            on_heartbeat=on_heartbeat,
        )

    except Exception:
        send("network_error", "sensor_failed")

    else:
        if not stop_event.is_set():
            send("network_error", "sensor_exited")
