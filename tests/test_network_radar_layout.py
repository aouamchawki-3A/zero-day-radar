import math
import pytest

from python.network_radar.radar_view import RadarNode, RadarView
from python.network_radar.radar_layout import layout_nodes


def test_empty_layout():
    assert layout_nodes(RadarView(())) == ()


def test_single_gateway():
    node = RadarNode("192.0.2.1", "eth0", True)
    points = layout_nodes(RadarView((node,)))

    assert len(points) == 1
    assert points[0].node == node
    assert math.hypot(
        points[0].x, points[0].y
    ) == pytest.approx(0.32)


def test_full_layout():
    nodes = tuple(
        RadarNode(f"192.0.2.{i}", "eth0")
        for i in range(1, 65)
    )
    points = layout_nodes(RadarView(nodes))

    assert len(points) == 64
    assert len({(p.x, p.y) for p in points}) == 64
    assert all(
        math.hypot(p.x, p.y) <= 1.0
        for p in points
    )


def test_ring_distribution():
    nodes = tuple(
        RadarNode(f"192.0.2.{i}", "eth0")
        for i in range(1, 65)
    )
    points = layout_nodes(RadarView(nodes))

    assert sum(
        math.isclose(math.hypot(p.x, p.y), 0.32)
        for p in points
    ) == 8

    assert sum(
        math.isclose(math.hypot(p.x, p.y), 0.60)
        for p in points
    ) == 20

    assert sum(
        math.isclose(math.hypot(p.x, p.y), 0.86)
        for p in points
    ) == 36


def test_stable_layout():
    view = RadarView((
        RadarNode("192.0.2.1", "eth0"),
        RadarNode("192.0.2.2", "eth0"),
    ))
    assert layout_nodes(view) == layout_nodes(view)
