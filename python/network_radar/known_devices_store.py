"""Private local storage for remembered network identities."""

import fcntl
import os
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path

from .known_devices import KnownDeviceRegistry
from .known_devices_codec import (
    MAX_STORE_BYTES,
    decode_known_devices,
    encode_known_devices,
)


STORE_NAME = "known_devices.json"


def _validate_directory(info, final=False):
    uid = os.geteuid()

    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("Invalid storage directory")

    if final:
        allowed = (
            info.st_uid == uid
            and stat.S_IMODE(info.st_mode) == 0o700
        )
    else:
        allowed = (
            info.st_uid in (0, uid)
            and (
                (info.st_mode & 0o022) == 0
                or (
                    info.st_uid == 0
                    and bool(info.st_mode & stat.S_ISVTX)
                )
            )
        )

    if not allowed:
        raise ValueError("Unsafe storage directory")


@contextmanager
def _private_directory(directory, create=False):
    path = Path(directory)

    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("Invalid storage directory")

    parts = path.parts[1:]

    if not parts:
        raise ValueError("Invalid storage directory")

    flags = (
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )

    fd = os.open("/", flags)

    try:
        _validate_directory(os.fstat(fd))

        for index, part in enumerate(parts):
            try:
                child = os.open(
                    part, flags, dir_fd=fd
                )
            except FileNotFoundError:
                if not create:
                    raise

                try:
                    os.mkdir(
                        part, 0o700, dir_fd=fd
                    )
                except FileExistsError:
                    pass

                child = os.open(
                    part, flags, dir_fd=fd
                )

            os.close(fd)
            fd = child

            _validate_directory(
                os.fstat(fd),
                final=index == len(parts) - 1,
            )

        yield fd

    finally:
        os.close(fd)


class KnownDevicesBusy(RuntimeError):
    """Another memory transaction is active."""


@contextmanager
def known_devices_transaction(directory):
    """Serialize cooperating memory writers without waiting."""
    with _private_directory(directory, create=True) as fd:
        try:
            fcntl.flock(
                fd, fcntl.LOCK_EX | fcntl.LOCK_NB
            )
        except BlockingIOError as error:
            raise KnownDevicesBusy(
                "Known-device storage is busy"
            ) from error

        yield


def _validate_file(info):
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_nlink != 1
        or info.st_size > MAX_STORE_BYTES
    ):
        raise ValueError("Unsafe known-device file")


def _file_info(directory_fd):
    try:
        info = os.stat(
            STORE_NAME,
            dir_fd=directory_fd,
            follow_symlinks=False,
        )
    except FileNotFoundError:
        return None

    _validate_file(info)
    return info


def _fingerprint(info):
    if info is None:
        return None

    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


class _KnownDevicesReplaced(ValueError):
    """The validated storage entry was replaced."""


def _check_replacement(directory_fd, previous):
    current = _file_info(directory_fd)

    if current is None:
        raise ValueError("Known-device file disappeared")

    if (
        current.st_dev,
        current.st_ino,
    ) != (
        previous.st_dev,
        previous.st_ino,
    ):
        raise _KnownDevicesReplaced(
            "Known-device file replaced"
        )

    return current


def _load_once(directory_fd, *, require_existing=False):
    previous = _file_info(directory_fd)

    if previous is None:
        if require_existing:
            raise ValueError("Known-device file disappeared")
        return KnownDeviceRegistry()

    try:
        fd = os.open(
            STORE_NAME,
            os.O_RDONLY
            | os.O_NOFOLLOW
            | os.O_NONBLOCK
            | os.O_CLOEXEC,
            dir_fd=directory_fd,
        )
    except FileNotFoundError as error:
        raise ValueError(
            "Known-device file disappeared"
        ) from error

    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())

        _check_replacement(directory_fd, previous)
        _validate_file(before)

        if _fingerprint(before) != _fingerprint(previous):
            raise ValueError("Known-device file changed")

        payload = stream.read(MAX_STORE_BYTES + 1)

        after = os.fstat(stream.fileno())
        current = _check_replacement(
            directory_fd, previous
        )

        _validate_file(after)

        if (
            _fingerprint(before) != _fingerprint(after)
            or _fingerprint(after) != _fingerprint(current)
        ):
            raise ValueError("Known-device file changed")

    return decode_known_devices(payload)


def load_known_devices(directory):
    with _private_directory(directory) as directory_fd:
        try:
            return _load_once(directory_fd)
        except _KnownDevicesReplaced:
            return _load_once(
                directory_fd, require_existing=True
            )


def save_known_devices(
    directory,
    registry: KnownDeviceRegistry,
):
    payload = encode_known_devices(registry)

    with _private_directory(directory, create=True) as directory_fd:
        previous = _file_info(directory_fd)
        temporary = ".known-" + secrets.token_hex(16)

        fd = os.open(
            temporary,
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | os.O_NOFOLLOW
            | os.O_CLOEXEC,
            0o600,
            dir_fd=directory_fd,
        )

        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())

            if (
                _fingerprint(previous)
                != _fingerprint(_file_info(directory_fd))
            ):
                raise ValueError("Known-device file changed")

            os.replace(
                temporary,
                STORE_NAME,
                src_dir_fd=directory_fd,
                dst_dir_fd=directory_fd,
            )

            os.fsync(directory_fd)

        finally:
            try:
                os.unlink(
                    temporary,
                    dir_fd=directory_fd,
                )
            except FileNotFoundError:
                pass
