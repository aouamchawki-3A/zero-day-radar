import json
import pytest

from python.network_radar.arp_parser import Neighbor
from python.network_radar.neighbor_state import parse_neighbor_states


ROW = {
    "dst": "192.0.2.1",
    "dev": "eth0",
    "lladdr": "88:28:7d:00:00:01",
    "state": ["REACHABLE"],
}

DEVICE = Neighbor(
    ROW["dst"], ROW["lladdr"], ROW["dev"]
)


def test_reachability_states():
    other = dict(
        ROW, dst="192.0.2.2",
        lladdr="88:28:7d:00:00:02",
        state=["STALE"],
    )

    result = parse_neighbor_states(json.dumps([ROW, other]))

    assert result[DEVICE] == "REACHABLE"
    assert result[Neighbor(
        other["dst"], other["lladdr"], other["dev"]
    )] == "STALE"


@pytest.mark.parametrize("changes", [
    {"dst": "invalid"},
    {"dst": "::1"},
    {"dev": "../eth0"},
    {"lladdr": None},
    {"lladdr": "invalid"},
    {"lladdr": "00:00:00:00:00:00"},
    {"state": ["UNKNOWN"]},
    {"state": ["STALE", "REACHABLE"]},
])
def test_invalid_neighbor_states(changes):
    row = dict(ROW, **changes)
    assert parse_neighbor_states(json.dumps([row])) == {}


def test_conflicting_states():
    other = dict(ROW, state=["STALE"])

    assert parse_neighbor_states(
        json.dumps([ROW, other, ROW])
    ) == {}


def test_malformed_json():
    assert parse_neighbor_states("not json") == {}


def test_non_array_json():
    assert parse_neighbor_states(json.dumps(ROW)) == {}


def test_oversized_data(monkeypatch):
    monkeypatch.setattr(
        "python.network_radar.neighbor_state.MAX_STATE_JSON", 10
    )

    assert parse_neighbor_states(json.dumps([ROW])) == {}


import subprocess
from unittest.mock import Mock

from python.network_radar.neighbor_state import read_neighbor_states


def test_read_neighbor_states(monkeypatch):
    monkeypatch.setattr(
        "python.network_radar.neighbor_state.shutil.which",
        lambda *args, **kwargs: "/usr/bin/ip",
    )

    runner = Mock(
        return_value=json.dumps([ROW]).encode("utf-8")
    )

    monkeypatch.setattr(
        "python.network_radar.neighbor_state._read_bounded_stdout",
        runner,
    )

    assert read_neighbor_states()[DEVICE] == "REACHABLE"
    assert runner.call_args.args[0] == [
        "/usr/bin/ip", "-j", "-4", "neigh", "show"
    ]
    assert runner.call_args.kwargs["timeout"] == 1.0
    assert runner.call_args.kwargs["max_bytes"] == 512 * 1024
    assert runner.call_args.kwargs["env"] == {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "LC_ALL": "C",
    }


@pytest.mark.parametrize("error", [
    OSError("unavailable"),
    subprocess.TimeoutExpired("ip", 1),
    subprocess.CalledProcessError(1, "ip"),
    ValueError("output limit exceeded"),
])
def test_reader_failure(monkeypatch, error):
    monkeypatch.setattr(
        "python.network_radar.neighbor_state.shutil.which",
        lambda *args, **kwargs: "/usr/bin/ip",
    )

    monkeypatch.setattr(
        "python.network_radar.neighbor_state._read_bounded_stdout",
        Mock(side_effect=error),
    )

    assert read_neighbor_states() == {}


def test_missing_ip_tool(monkeypatch):
    monkeypatch.setattr(
        "python.network_radar.neighbor_state.shutil.which",
        lambda *args, **kwargs: None,
    )

    assert read_neighbor_states() == {}


@pytest.mark.parametrize("output", [
    bytes([255, 254]),
    b"x" * (512 * 1024 + 1),
])
def test_invalid_reader_output(monkeypatch, output):
    monkeypatch.setattr(
        "python.network_radar.neighbor_state.shutil.which",
        lambda *args, **kwargs: "/usr/bin/ip",
    )

    monkeypatch.setattr(
        "python.network_radar.neighbor_state._read_bounded_stdout",
        Mock(return_value=output),
    )

    assert read_neighbor_states() == {}
