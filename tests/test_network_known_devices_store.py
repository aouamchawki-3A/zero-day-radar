import os
import stat

import pytest

from python.network_radar.arp_parser import Neighbor
from python.network_radar.known_devices import KnownDeviceRegistry
from python.network_radar import known_devices_store as store


DEVICE = Neighbor(
    "192.168.1.10",
    "02:00:00:00:00:01",
    "eth0",
)


@pytest.fixture
def directory(tmp_path):
    path = tmp_path / "private"
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


@pytest.fixture
def registry():
    result = KnownDeviceRegistry()
    result.remember(DEVICE)
    return result


def test_missing_store_is_empty(directory):
    assert store.load_known_devices(
        directory
    ).snapshot() == ()


def test_save_and_restore(directory, registry):
    store.save_known_devices(directory, registry)

    restored = store.load_known_devices(directory)
    path = directory / store.STORE_NAME

    assert restored.is_known(DEVICE)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.stat().st_uid == os.geteuid()


def test_atomic_replacement(directory, registry):
    store.save_known_devices(directory, registry)
    path = directory / store.STORE_NAME
    original_inode = path.stat().st_ino

    registry.clear()
    store.save_known_devices(directory, registry)

    assert path.stat().st_ino != original_inode
    assert store.load_known_devices(
        directory
    ).snapshot() == ()
    assert list(directory.iterdir()) == [path]


def test_unsafe_directory(directory, registry):
    directory.chmod(0o755)

    with pytest.raises(ValueError):
        store.load_known_devices(directory)

    with pytest.raises(ValueError):
        store.save_known_devices(directory, registry)


def test_symlink_directory(directory):
    alias = directory.parent / "alias"
    alias.symlink_to(directory, target_is_directory=True)

    with pytest.raises(OSError):
        store.load_known_devices(alias)


def test_symlink_ancestor(directory):
    alias = directory.parent / "alias"
    alias.symlink_to(
        directory.parent,
        target_is_directory=True,
    )

    with pytest.raises(OSError):
        store.load_known_devices(alias / directory.name)


@pytest.mark.parametrize("kind", [
    "symlink",
    "dangling",
    "hardlink",
    "fifo",
    "directory",
    "public",
    "oversized",
])
def test_unsafe_file(directory, registry, kind):
    path = directory / store.STORE_NAME
    target = directory / "target"

    if kind == "symlink":
        target.write_bytes(b"unchanged")
        path.symlink_to(target)

    elif kind == "dangling":
        path.symlink_to(target)

    elif kind == "hardlink":
        target.write_bytes(b"unchanged")
        target.chmod(0o600)
        os.link(target, path)

    elif kind == "fifo":
        os.mkfifo(path, 0o600)

    elif kind == "directory":
        path.mkdir()

    elif kind == "public":
        path.write_bytes(b"unchanged")
        path.chmod(0o644)

    elif kind == "oversized":
        path.write_bytes(
            b"x" * (store.MAX_STORE_BYTES + 1)
        )
        path.chmod(0o600)

    with pytest.raises(ValueError):
        store.load_known_devices(directory)

    with pytest.raises(ValueError):
        store.save_known_devices(directory, registry)

    if kind in ("symlink", "hardlink"):
        assert target.read_bytes() == b"unchanged"


def test_corrupt_store(directory):
    path = directory / store.STORE_NAME
    path.write_bytes(b"invalid JSON")
    path.chmod(0o600)

    with pytest.raises(ValueError):
        store.load_known_devices(directory)


def test_failed_replace_preserves_store(
    directory, registry, monkeypatch,
):
    store.save_known_devices(directory, registry)
    path = directory / store.STORE_NAME
    original = path.read_bytes()

    def fail(*args, **kwargs):
        raise OSError("Simulated replacement failure")

    registry.clear()

    monkeypatch.setattr(store.os, "replace", fail)

    with pytest.raises(OSError):
        store.save_known_devices(directory, registry)

    assert path.read_bytes() == original
    assert list(directory.iterdir()) == [path]


def test_load_does_not_create_directory(tmp_path):
    directory = tmp_path / "missing" / "private"

    with pytest.raises(FileNotFoundError):
        store.load_known_devices(directory)

    assert not directory.parent.exists()


def test_save_creates_private_directories(
    tmp_path, registry,
):
    directory = tmp_path / "missing" / "private"

    store.save_known_devices(directory, registry)

    assert stat.S_IMODE(
        directory.stat().st_mode
    ) == 0o700

    assert stat.S_IMODE(
        directory.parent.stat().st_mode
    ) == 0o700

    assert store.load_known_devices(
        directory
    ).is_known(DEVICE)


def test_writable_ancestor_rejected(
    tmp_path, registry,
):
    parent = tmp_path / "unsafe"
    parent.mkdir()
    parent.chmod(0o777)

    directory = parent / "private"
    directory.mkdir(mode=0o700)

    with pytest.raises(ValueError):
        store.load_known_devices(directory)

    with pytest.raises(ValueError):
        store.save_known_devices(directory, registry)

    assert not (directory / store.STORE_NAME).exists()


def test_save_rejects_symlink_ancestor(
    tmp_path, registry,
):
    target = tmp_path / "target"
    target.mkdir(mode=0o700)

    alias = tmp_path / "alias"
    alias.symlink_to(target, target_is_directory=True)

    with pytest.raises(OSError):
        store.save_known_devices(
            alias / "private",
            registry,
        )

    assert not (target / "private").exists()


def test_relative_directory_rejected(registry):
    with pytest.raises(ValueError):
        store.load_known_devices("relative-storage")

    with pytest.raises(ValueError):
        store.save_known_devices(
            "relative-storage", registry
        )
