"""Logical radar coordinates, not physical distances."""

import math
from dataclasses import dataclass

from .radar_view import RadarNode, RadarView


@dataclass(frozen=True)
class RadarPoint:
    node: RadarNode
    x: float
    y: float


def layout_nodes(view: RadarView) -> tuple[RadarPoint, ...]:
    points = []
    offset = 0

    for ring, (capacity, radius) in enumerate(
        ((8, 0.32), (20, 0.60), (36, 0.86))
    ):
        group = view.nodes[offset:offset + capacity]

        if not group:
            break

        for index, node in enumerate(group):
            angle = (
                -math.pi / 2
                + ring * math.pi / 12
                + math.tau * index / len(group)
            )
            points.append(RadarPoint(
                node=node,
                x=radius * math.cos(angle),
                y=radius * math.sin(angle),
            ))

        offset += len(group)

    return tuple(points)
