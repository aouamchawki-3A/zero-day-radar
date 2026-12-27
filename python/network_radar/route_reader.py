"""Bounded, passive Linux IPv4 route reader."""

from pathlib import Path

from .route_parser import DefaultRoute, parse_default_routes


MAX_ROUTE_BYTES = 1024 * 1024


def read_default_routes(
    path: str | Path = "/proc/net/route",
) -> tuple[DefaultRoute, ...]:

    with Path(path).open("rb") as stream:
        data = stream.read(MAX_ROUTE_BYTES + 1)

    if len(data) > MAX_ROUTE_BYTES:
        raise ValueError("Route table exceeds size limit")

    return parse_default_routes(data.decode("ascii"))
