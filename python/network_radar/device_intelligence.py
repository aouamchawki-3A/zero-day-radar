"""Session-scoped passive device intelligence."""

import math
from dataclasses import dataclass, field

from .arp_parser import Neighbor
from .vendor_lookup import VendorLookup
from .neighbor_state import VALID_STATES


@dataclass(frozen=True)
class DeviceProfile:
    identity_state: str = "UNKNOWN"
    mac: str | None = field(default=None, repr=False)
    vendor: str | None = None
    device_type: str = "UNKNOWN"
    first_observed: float | None = None
    last_observed: float | None = None
    reachability: str = "UNKNOWN"


class DeviceIntelligence:

    def __init__(self, vendor_lookup: VendorLookup):
        self._vendor_lookup = vendor_lookup
        self._profiles = {}
        self._last_capture = None

    def clear(self):
        self._profiles.clear()
        self._last_capture = None

    def update(self, neighbors: tuple[Neighbor, ...], observed_at: float, reachability=None):
        if not math.isfinite(observed_at) or observed_at < 0:
            raise ValueError("Invalid observation timestamp")

        if (
            self._last_capture is not None
            and observed_at < self._last_capture
        ):
            raise ValueError("Stale device observation")

        groups = {}

        for neighbor in neighbors:
            key = (neighbor.interface, neighbor.ip)
            groups.setdefault(key, set()).add(neighbor)

        profiles = {}

        for key, group in groups.items():
            if len(group) != 1:
                profiles[key] = DeviceProfile(
                    identity_state="CONFLICT",
                    last_observed=observed_at,
                )
                continue

            neighbor = next(iter(group))
            previous = self._profiles.get(key)
            first = observed_at

            if previous is not None and previous.mac == neighbor.mac:
                first = previous.first_observed

            state = (reachability or {}).get(neighbor, "UNKNOWN")

            if not isinstance(state, str) or state not in VALID_STATES:
                state = "UNKNOWN"

            profiles[key] = DeviceProfile(
                identity_state="OBSERVED",
                reachability=state,
                mac=neighbor.mac,
                vendor=self._vendor_lookup.lookup(neighbor.mac),
                first_observed=first,
                last_observed=observed_at,
            )

        self._profiles = profiles
        self._last_capture = observed_at

    def profile(self, interface: str, ip: str) -> DeviceProfile:
        return self._profiles.get((interface, ip), DeviceProfile())
