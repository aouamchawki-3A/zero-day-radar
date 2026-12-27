"""Session-scoped network device trust registry."""

from .arp_parser import Neighbor


class DeviceTrustRegistry:

    def __init__(self):
        self._observed = {}
        self._revisions = {}
        self._next_revision = 0
        self._approved: set[Neighbor] = set()

    def update(self, neighbors: tuple[Neighbor, ...]):
        groups = {}

        for neighbor in neighbors:
            key = (neighbor.interface, neighbor.ip)
            groups.setdefault(key, set()).add(neighbor)

        previous = self._observed
        self._observed = {
            key: next(iter(group))
            for key, group in groups.items()
            if len(group) == 1
        }

        revisions = {}

        for key, neighbor in self._observed.items():
            if previous.get(key) == neighbor:
                revisions[key] = self._revisions[key]
            else:
                self._next_revision += 1
                revisions[key] = self._next_revision

        self._revisions = revisions

        self._approved.intersection_update(
            self._observed.values()
        )

    def approve(self, interface: str, ip: str) -> bool:
        neighbor = self._observed.get((interface, ip))

        if neighbor is None:
            return False

        self._approved.add(neighbor)
        return True

    def revoke(self, interface: str, ip: str):
        neighbor = self._observed.get((interface, ip))

        if neighbor is not None:
            self._approved.discard(neighbor)

    def is_approved(self, interface: str, ip: str) -> bool:
        neighbor = self._observed.get((interface, ip))
        return neighbor in self._approved

    def revision(self, interface: str, ip: str) -> int | None:
        return self._revisions.get((interface, ip))
