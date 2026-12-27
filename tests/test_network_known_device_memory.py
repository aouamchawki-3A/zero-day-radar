from dataclasses import replace

from python.network_radar.arp_parser import Neighbor
from python.network_radar import known_device_memory as memory
from python.network_radar.known_devices_store import STORE_NAME


DEVICE = Neighbor(
    "192.168.1.10",
    "02:00:00:00:00:01",
    "eth0",
)


def test_startup_creates_nothing(tmp_path):
    path = tmp_path / "private"
    registry = memory.KnownDeviceMemory(path)

    assert registry.available
    assert registry.snapshot() == ()
    assert not path.exists()


def test_remember_across_sessions(tmp_path):
    path = tmp_path / "private"

    first = memory.KnownDeviceMemory(path)
    assert first.remember(DEVICE)

    second = memory.KnownDeviceMemory(path)

    assert second.available
    assert second.is_known(DEVICE)


def test_forget_across_sessions(tmp_path):
    path = tmp_path / "private"

    first = memory.KnownDeviceMemory(path)
    first.remember(DEVICE)

    second = memory.KnownDeviceMemory(path)
    assert second.forget(DEVICE)

    third = memory.KnownDeviceMemory(path)

    assert not third.is_known(DEVICE)


def test_duplicate_does_not_rewrite(tmp_path):
    path = tmp_path / "private"
    registry = memory.KnownDeviceMemory(path)

    assert registry.remember(DEVICE)

    inode = (path / STORE_NAME).stat().st_ino

    assert not registry.remember(DEVICE)
    assert (path / STORE_NAME).stat().st_ino == inode


def test_invalid_identity_creates_nothing(tmp_path):
    path = tmp_path / "private"
    registry = memory.KnownDeviceMemory(path)

    invalid = replace(DEVICE, mac="invalid")

    assert not registry.remember(invalid)
    assert not path.exists()


def test_corrupt_store_is_preserved(tmp_path):
    path = tmp_path / "private"
    path.mkdir(mode=0o700)
    path.chmod(0o700)

    file = path / STORE_NAME
    file.write_bytes(b"invalid")
    file.chmod(0o600)

    registry = memory.KnownDeviceMemory(path)

    assert not registry.available
    assert not registry.remember(DEVICE)
    assert file.read_bytes() == b"invalid"


def test_later_corruption_blocks_save(tmp_path):
    path = tmp_path / "private"
    registry = memory.KnownDeviceMemory(path)

    assert registry.remember(DEVICE)

    file = path / STORE_NAME
    file.write_bytes(b"corrupt")

    other = replace(DEVICE, ip="192.168.1.11")

    assert not registry.remember(other)
    assert not registry.available
    assert registry.snapshot() == ()
    assert file.read_bytes() == b"corrupt"


def test_storage_failure_is_isolated(
    tmp_path, monkeypatch,
):
    path = tmp_path / "private"
    registry = memory.KnownDeviceMemory(path)

    def fail(*args, **kwargs):
        raise OSError("Simulated storage failure")

    monkeypatch.setattr(
        memory, "save_known_devices", fail
    )

    assert not registry.remember(DEVICE)
    assert not registry.available
    assert not registry.is_known(DEVICE)


def test_sequential_updates_preserved(tmp_path):
    path = tmp_path / "private"

    first = memory.KnownDeviceMemory(path)
    second = memory.KnownDeviceMemory(path)

    other = replace(DEVICE, ip="192.168.1.11")

    assert first.remember(DEVICE)
    assert second.remember(other)

    restored = memory.KnownDeviceMemory(path)

    assert restored.is_known(DEVICE)
    assert restored.is_known(other)


def test_overlapping_updates_are_serialized(
    tmp_path, monkeypatch,
):
    path = tmp_path / "private"

    first = memory.KnownDeviceMemory(path)
    second = memory.KnownDeviceMemory(path)

    other = replace(
        DEVICE,
        ip="192.168.1.11",
        mac="02:00:00:00:00:02",
    )

    original_read = first._read
    attempts = []

    def overlapping_read():
        current = original_read()
        attempts.append(second.remember(other))
        return current

    monkeypatch.setattr(
        first, "_read", overlapping_read
    )

    assert first.remember(DEVICE)
    assert attempts == [False]
    assert second.available
    assert second.remember(other)

    restored = memory.KnownDeviceMemory(path)

    assert restored.is_known(DEVICE)
    assert restored.is_known(other)


def test_lock_across_processes(tmp_path):
    import subprocess
    import sys

    from python.network_radar.known_devices_store import (
        known_devices_transaction,
    )

    path = tmp_path / "private"

    script = """
import sys
from pathlib import Path
from python.network_radar.arp_parser import Neighbor
from python.network_radar.known_device_memory import KnownDeviceMemory

registry = KnownDeviceMemory(Path(sys.argv[1]))
device = Neighbor(
    "192.168.1.10",
    "02:00:00:00:00:01",
    "eth0",
)

expected = sys.argv[2] == "success"

assert registry.remember(device) == expected
assert registry.available
"""

    def run_child(expected):
        subprocess.run(
            [
                sys.executable,
                "-c",
                script,
                str(path),
                expected,
            ],
            check=True,
            timeout=15,
        )

    with known_devices_transaction(path):
        run_child("busy")
        assert not (path / STORE_NAME).exists()

    run_child("success")

    restored = memory.KnownDeviceMemory(path)
    assert restored.is_known(DEVICE)


def test_startup_during_atomic_replacement(
    tmp_path, monkeypatch,
):
    from python.network_radar import (
        known_devices_store as store,
    )

    path = tmp_path / "private"
    writer = memory.KnownDeviceMemory(path)

    other = replace(
        DEVICE,
        ip="192.168.1.11",
        mac="02:00:00:00:00:02",
    )

    assert writer.remember(DEVICE)

    original_info = store._file_info
    replaced = False

    def concurrent_replacement(directory_fd):
        nonlocal replaced

        info = original_info(directory_fd)

        if not replaced and info is not None:
            replaced = True
            assert writer.remember(other)

        return info

    monkeypatch.setattr(
        store, "_file_info",
        concurrent_replacement,
    )

    restored = memory.KnownDeviceMemory(path)

    assert replaced
    assert restored.available
    assert restored.is_known(DEVICE)
    assert restored.is_known(other)


def test_startup_replacement_retry_is_bounded(
    tmp_path, monkeypatch,
):
    from python.network_radar import (
        known_devices_store as store,
    )

    path = tmp_path / "private"
    writer = memory.KnownDeviceMemory(path)

    assert writer.remember(DEVICE)

    devices = [
        replace(
            DEVICE,
            ip=f"192.168.1.{i}",
            mac=f"02:00:00:00:00:{i:02x}",
        )
        for i in (11, 12)
    ]

    pending = list(devices)
    original = store._check_replacement
    updating = False

    def repeated_replacement(directory_fd, previous):
        nonlocal updating

        if pending and not updating:
            updating = True
            try:
                assert writer.remember(pending.pop(0))
            finally:
                updating = False

        return original(directory_fd, previous)

    monkeypatch.setattr(
        store, "_check_replacement",
        repeated_replacement,
    )

    restored = memory.KnownDeviceMemory(path)

    assert not pending
    assert not restored.available

    stable = memory.KnownDeviceMemory(path)

    assert stable.available
    assert stable.is_known(DEVICE)
    assert all(stable.is_known(d) for d in devices)


def test_startup_retry_rejects_disappearance(
    tmp_path, monkeypatch,
):
    from python.network_radar import (
        known_devices_store as store,
    )

    path = tmp_path / "private"
    writer = memory.KnownDeviceMemory(path)

    assert writer.remember(DEVICE)

    other = replace(
        DEVICE,
        ip="192.168.1.11",
        mac="02:00:00:00:00:02",
    )

    original = store._check_replacement
    replaced = False

    def replacement_then_removal(directory_fd, previous):
        nonlocal replaced

        if replaced:
            return original(directory_fd, previous)

        replaced = True
        assert writer.remember(other)

        try:
            return original(directory_fd, previous)
        except store._KnownDevicesReplaced:
            (path / STORE_NAME).unlink()
            raise

    monkeypatch.setattr(
        store, "_check_replacement",
        replacement_then_removal,
    )

    restored = memory.KnownDeviceMemory(path)

    assert replaced
    assert not restored.available
    assert not restored.is_known(DEVICE)
