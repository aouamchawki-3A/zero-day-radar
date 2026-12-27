"""Failure-isolated persistent known device memory."""

from .known_devices import (
    KnownDeviceRegistry,
    valid_identity,
)
from .known_devices_store import (
    KnownDevicesBusy,
    known_devices_transaction,
    load_known_devices,
    save_known_devices,
)


class KnownDeviceMemory:

    def __init__(self, directory):
        self._directory = directory
        self._registry = KnownDeviceRegistry()
        self._available = True
        self._last_change_busy = False

        try:
            self._registry = self._read()
        except (OSError, ValueError):
            self._disable()

    @property
    def available(self) -> bool:
        return self._available

    @property
    def last_change_busy(self) -> bool:
        return self._last_change_busy

    def _read(self):
        try:
            return load_known_devices(self._directory)
        except FileNotFoundError:
            return KnownDeviceRegistry()

    def _disable(self):
        self._available = False
        self._registry.clear()

    def is_known(self, neighbor) -> bool:
        return (
            self._available
            and self._registry.is_known(neighbor)
        )

    def snapshot(self):
        return self._registry.snapshot()

    def remember(self, neighbor) -> bool:
        return self._change(neighbor, remember=True)

    def forget(self, neighbor) -> bool:
        return self._change(neighbor, remember=False)

    def _change(self, neighbor, remember: bool) -> bool:
        self._last_change_busy = False
        if (
            not self._available
            or not valid_identity(neighbor)
        ):
            return False

        try:
            with known_devices_transaction(self._directory):
                current = self._read()
                self._registry = current

                if remember:
                    if current.is_known(neighbor):
                        return False

                    changed = current.remember(neighbor)
                else:
                    changed = current.forget(neighbor)

                if not changed:
                    return False

                save_known_devices(
                    self._directory,
                    current,
                )

        except KnownDevicesBusy:
            self._last_change_busy = True
            return False

        except (OSError, ValueError):
            self._disable()
            return False

        return True
