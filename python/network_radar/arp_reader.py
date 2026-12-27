"""Bounded, passive Linux ARP cache reader."""

from pathlib import Path

from .arp_parser import Neighbor, parse_arp_table


MAX_ARP_BYTES = 1024 * 1024


def read_arp_table(
    path: str | Path = "/proc/net/arp",
) -> tuple[Neighbor, ...]:

    with Path(path).open("rb") as stream:
        data = stream.read(MAX_ARP_BYTES + 1)

    if len(data) > MAX_ARP_BYTES:
        raise ValueError("ARP table exceeds size limit")

    return parse_arp_table(data.decode("ascii"))
