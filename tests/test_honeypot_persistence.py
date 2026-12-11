import subprocess
import sys
from pathlib import Path


def test_deleted_decoy_across_process_restart(tmp_path):
    decoy = tmp_path / "test_decoy.env"
    root = Path(__file__).resolve().parents[1]

    code = (
        "import sys; "
        "from soc_modules import ZeroDaySOCModules; "
        "print(ZeroDaySOCModules.setup_honeypot(sys.argv[1]))"
    )

    def startup():
        result = subprocess.run(
            [sys.executable, "-c", code, str(decoy)],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        )
        return result.stdout.strip()

    assert startup() == "[OK] Honeypot initialized."
    assert decoy.exists()

    decoy.unlink()

    status = startup()
    assert status == "[ALERT] Honeypot file deleted."
    assert not decoy.exists()


def test_state_content_tampering(tmp_path):
    from soc_modules import ZeroDaySOCModules

    decoy = tmp_path / "decoy.env"
    state = tmp_path / "decoy.env.radar-state"

    assert ZeroDaySOCModules.setup_honeypot(decoy).startswith("[OK]")
    state.write_bytes(b"tampered")

    assert ZeroDaySOCModules.setup_honeypot(decoy) == (
        "[ALERT] Honeypot state invalid."
    )
    assert state.read_bytes() == b"tampered"


def test_state_permissions_tampering(tmp_path):
    from soc_modules import ZeroDaySOCModules

    decoy = tmp_path / "decoy.env"
    state = tmp_path / "decoy.env.radar-state"

    assert ZeroDaySOCModules.setup_honeypot(decoy).startswith("[OK]")
    state.chmod(0o644)

    assert ZeroDaySOCModules.setup_honeypot(decoy) == (
        "[ALERT] Honeypot state invalid."
    )


def test_state_deleted_while_running(tmp_path):
    from soc_modules import ZeroDaySOCModules

    decoy = tmp_path / "decoy.env"
    state = tmp_path / "decoy.env.radar-state"

    assert ZeroDaySOCModules.setup_honeypot(decoy).startswith("[OK]")
    state.unlink()

    assert ZeroDaySOCModules.setup_honeypot(decoy) == (
        "[ALERT] Honeypot state invalid."
    )
    assert not state.exists()


def test_state_symlink_rejected(tmp_path):
    from soc_modules import ZeroDaySOCModules

    decoy = tmp_path / "decoy.env"
    state = tmp_path / "decoy.env.radar-state"
    target = tmp_path / "protected.txt"

    target.write_bytes(b"protected content")
    target.chmod(0o600)
    state.symlink_to(target)

    assert ZeroDaySOCModules.setup_honeypot(decoy).startswith("[ALERT]")
    assert not decoy.exists()
    assert target.read_bytes() == b"protected content"
    assert state.is_symlink()


def test_state_symlink_is_high_risk(tmp_path):
    from soc_modules import ZeroDaySOCModules
    from honeypot_events import HoneypotEventAdapter

    decoy = tmp_path / "decoy.env"
    state = tmp_path / "decoy.env.radar-state"
    target = tmp_path / "external.txt"

    assert ZeroDaySOCModules.setup_honeypot(decoy).startswith("[OK]")

    state.rename(target)
    state.symlink_to(target)

    status = ZeroDaySOCModules.setup_honeypot(decoy)
    event = HoneypotEventAdapter(decoy).update(status)

    assert event["event"] == "state_invalid"
    assert event["level"] == "HIGH"


def test_state_hardlink_rejected(tmp_path):
    from soc_modules import ZeroDaySOCModules

    decoy = tmp_path / "decoy.env"
    state = tmp_path / "decoy.env.radar-state"
    target = tmp_path / "external.txt"

    assert ZeroDaySOCModules.setup_honeypot(decoy).startswith("[OK]")

    original = state.read_bytes()
    target.hardlink_to(state)

    assert ZeroDaySOCModules.setup_honeypot(decoy) == (
        "[ALERT] Honeypot state invalid."
    )

    assert target.read_bytes() == original


def check_replacement_race(tmp_path, state_file):
    import os
    from unittest.mock import patch
    from soc_modules import ZeroDaySOCModules

    decoy = tmp_path / "decoy.env"
    state = tmp_path / "decoy.env.radar-state"

    assert ZeroDaySOCModules.setup_honeypot(decoy).startswith("[OK]")

    target = state if state_file else decoy
    replacement = tmp_path / "replacement"

    replacement.write_bytes(b"tampered")
    replacement.chmod(0o600)

    original = target.stat()
    real_fstat = os.fstat
    replaced = False

    def racing_fstat(fd):
        nonlocal replaced
        info = real_fstat(fd)

        if (
            not replaced
            and info.st_ino == original.st_ino
            and info.st_dev == original.st_dev
        ):
            os.replace(replacement, target)
            replaced = True

        return info

    with patch("soc_modules.os.fstat", side_effect=racing_fstat):
        status = ZeroDaySOCModules.setup_honeypot(decoy)

    assert replaced
    assert status.startswith("[ALERT]"), status
    assert target.read_bytes() == b"tampered"


def test_decoy_replacement_race(tmp_path):
    check_replacement_race(tmp_path, False)


def test_state_replacement_race(tmp_path):
    check_replacement_race(tmp_path, True)


def check_creation_race(tmp_path, state_file):
    import os
    from unittest.mock import patch
    from soc_modules import ZeroDaySOCModules

    decoy = tmp_path / "decoy.env"
    state = tmp_path / "decoy.env.radar-state"
    target = state if state_file else decoy

    replacement = tmp_path / "replacement"
    replacement.write_bytes(b"tampered")
    replacement.chmod(0o600)

    real_open = os.open
    replaced = False

    def racing_open(path, flags, *args, **kwargs):
        nonlocal replaced

        fd = real_open(path, flags, *args, **kwargs)

        if (
            not replaced
            and os.path.basename(os.fsdecode(path)) == target.name
            and flags & os.O_CREAT
        ):
            os.replace(replacement, target)
            replaced = True

        return fd

    with patch("soc_modules.os.open", side_effect=racing_open):
        status = ZeroDaySOCModules.setup_honeypot(decoy)

    assert replaced
    assert status.startswith("[ALERT]"), status
    assert target.read_bytes() == b"tampered"

    if state_file:
        assert not decoy.exists()


def test_decoy_creation_race(tmp_path):
    check_creation_race(tmp_path, False)


def test_state_creation_race(tmp_path):
    check_creation_race(tmp_path, True)


def test_deletion_during_creation(tmp_path, monkeypatch):
    import os
    from soc_modules import ZeroDaySOCModules

    decoy = tmp_path / "decoy.env"
    state = tmp_path / "decoy.env.radar-state"

    real_open = os.open
    deleted = False

    def racing_open(path, flags, *args, **kwargs):
        nonlocal deleted
        fd = real_open(path, flags, *args, **kwargs)

        if (
            not deleted
            and os.path.basename(os.fsdecode(path)) == decoy.name
            and flags & os.O_CREAT
        ):
            decoy.unlink()
            deleted = True

        return fd

    monkeypatch.setattr(os, "open", racing_open)

    status = ZeroDaySOCModules.setup_honeypot(decoy)

    assert deleted
    assert not decoy.exists()
    assert state.exists()
    assert status == "[ALERT] Honeypot file deleted."


def test_parent_directory_replacement(tmp_path, monkeypatch):
    import os
    from soc_modules import ZeroDaySOCModules

    folder = tmp_path / "protected"
    folder.mkdir(mode=0o700)

    moved = tmp_path / "original"
    decoy = folder / "decoy.env"

    real_open = os.open
    replaced = False

    def racing_open(path, flags, *args, **kwargs):
        nonlocal replaced

        if (
            not replaced
            and os.path.basename(os.fsdecode(path)) == "decoy.env"
            and flags & os.O_CREAT
        ):
            folder.rename(moved)
            folder.mkdir(mode=0o700)
            replaced = True

        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", racing_open)

    status = ZeroDaySOCModules.setup_honeypot(decoy)

    assert replaced
    assert status.startswith("[ALERT]"), status
    assert not decoy.exists()


def test_parent_symlink_rejected(tmp_path):
    from soc_modules import ZeroDaySOCModules

    target = tmp_path / "external"
    target.mkdir()

    folder = tmp_path / "protected"
    folder.symlink_to(target, target_is_directory=True)

    status = ZeroDaySOCModules.setup_honeypot(
        folder / "decoy.env"
    )

    assert status.startswith("[ALERT]")
    assert not list(target.iterdir())


def test_parent_replaced_during_state_creation(tmp_path, monkeypatch):
    import os
    from soc_modules import ZeroDaySOCModules

    folder = tmp_path / "protected"
    folder.mkdir(mode=0o700)
    moved = tmp_path / "original"

    real_open = os.open
    replaced = False

    def racing_open(path, flags, *args, **kwargs):
        nonlocal replaced

        if (
            not replaced
            and os.path.basename(os.fsdecode(path))
            == "decoy.env.radar-state"
            and flags & os.O_CREAT
        ):
            folder.rename(moved)
            folder.mkdir(mode=0o700)
            replaced = True

        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", racing_open)

    status = ZeroDaySOCModules.setup_honeypot(
        folder / "decoy.env"
    )

    assert replaced
    assert status.startswith("[ALERT]")
    assert not list(folder.iterdir())


import pytest


@pytest.mark.parametrize("registered", [True, False])
def test_decoy_hardlink_rejected(tmp_path, registered):
    from soc_modules import ZeroDaySOCModules

    decoy = tmp_path / "decoy.env"
    state = tmp_path / "decoy.env.radar-state"
    alias = tmp_path / "alias.env"

    if registered:
        assert ZeroDaySOCModules.setup_honeypot(
            decoy
        ).startswith("[OK]")
    else:
        decoy.write_bytes(
            b"# CONFIG_PASSWORD=Admin123!_DO_NOT_TOUCH\n"
        )
        decoy.chmod(0o600)

    original = decoy.read_bytes()
    alias.hardlink_to(decoy)

    status = ZeroDaySOCModules.setup_honeypot(decoy)

    assert status == "[ALERT] Honeypot integrity violation."
    assert decoy.read_bytes() == original
    assert alias.read_bytes() == original
    assert decoy.stat().st_nlink == 2
    assert state.exists() == registered


@pytest.mark.parametrize("registered", [True, False])
def test_decoy_owner_rejected(
    tmp_path, monkeypatch, registered
):
    import os
    from soc_modules import ZeroDaySOCModules

    decoy = tmp_path / "decoy.env"
    state = tmp_path / "decoy.env.radar-state"

    if registered:
        assert ZeroDaySOCModules.setup_honeypot(
            decoy
        ).startswith("[OK]")
    else:
        decoy.write_bytes(
            b"# CONFIG_PASSWORD=Admin123!_DO_NOT_TOUCH\n"
        )
        decoy.chmod(0o600)

    original = decoy.read_bytes()
    identity = decoy.stat()
    real_stat = os.stat
    real_fstat = os.fstat

    class ForeignOwner:
        def __init__(self, info):
            self.info = info
            self.st_uid = os.geteuid() + 1

        def __getattr__(self, name):
            return getattr(self.info, name)

    def simulate_owner(info):
        if (
            info.st_dev == identity.st_dev
            and info.st_ino == identity.st_ino
        ):
            return ForeignOwner(info)
        return info

    def mocked_stat(*args, **kwargs):
        return simulate_owner(
            real_stat(*args, **kwargs)
        )

    def mocked_fstat(fd):
        return simulate_owner(real_fstat(fd))

    with monkeypatch.context() as patch:
        patch.setattr(os, "stat", mocked_stat)
        patch.setattr(os, "fstat", mocked_fstat)

        status = ZeroDaySOCModules.setup_honeypot(decoy)

    assert status == "[ALERT] Honeypot integrity violation."
    assert decoy.read_bytes() == original
    assert state.exists() == registered


@pytest.mark.parametrize("restart", [False, True])
def test_identical_decoy_replacement(tmp_path, restart):
    import os
    from soc_modules import ZeroDaySOCModules

    decoy = tmp_path / "decoy.env"
    state = tmp_path / "decoy.env.radar-state"
    replacement = tmp_path / "replacement.env"

    assert ZeroDaySOCModules.setup_honeypot(
        decoy
    ).startswith("[OK]")

    original = decoy.read_bytes()
    original_state = state.read_bytes()
    identity = decoy.stat()

    replacement.write_bytes(original)
    replacement.chmod(0o600)

    os.replace(replacement, decoy)

    assert decoy.stat().st_ino != identity.st_ino

    if restart:
        root = Path(__file__).resolve().parents[1]

        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; "
                "from soc_modules import ZeroDaySOCModules; "
                "print(ZeroDaySOCModules.setup_honeypot(sys.argv[1]))",
                str(decoy)
            ],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
            timeout=10
        )

        status = result.stdout.strip()

    else:
        status = ZeroDaySOCModules.setup_honeypot(decoy)

    assert status.startswith("[ALERT]"), status
    assert decoy.read_bytes() == original
    assert state.read_bytes() == original_state


def test_unregistered_decoy_not_adopted(tmp_path):
    from soc_modules import ZeroDaySOCModules

    decoy = tmp_path / "decoy.env"
    state = tmp_path / "decoy.env.radar-state"

    original = b"# CONFIG_PASSWORD=Admin123!_DO_NOT_TOUCH\n"

    decoy.write_bytes(original)
    decoy.chmod(0o600)

    status = ZeroDaySOCModules.setup_honeypot(decoy)

    assert status.startswith("[ALERT]"), status
    assert not state.exists()
    assert decoy.read_bytes() == original


@pytest.mark.parametrize("payload", [
    b"zero-day-radar-honeypot-v1\n",
    b"enrollment-pending\n",
    b"x" * 1024,
    b"zero-day-radar-honeypot-v2\n0:0:0:0:0:0\n",
])
def test_invalid_trust_record_preserved(tmp_path, payload):
    from soc_modules import ZeroDaySOCModules

    decoy = tmp_path / "decoy.env"
    state = tmp_path / "decoy.env.radar-state"

    assert ZeroDaySOCModules.setup_honeypot(
        decoy
    ).startswith("[OK]")

    original = decoy.read_bytes()

    state.write_bytes(payload)

    status = ZeroDaySOCModules.setup_honeypot(decoy)

    assert status.startswith("[ALERT]"), status
    assert state.read_bytes() == payload
    assert decoy.read_bytes() == original


@pytest.mark.parametrize("mode", [0o770, 0o707])
@pytest.mark.parametrize("registered", [True, False])
def test_unsafe_decoy_parent_rejected(
    tmp_path, mode, registered
):
    from soc_modules import ZeroDaySOCModules

    folder = tmp_path / "protected"
    folder.mkdir(mode=0o700)

    decoy = folder / "decoy.env"
    state = folder / "decoy.env.radar-state"

    if registered:
        assert ZeroDaySOCModules.setup_honeypot(
            decoy
        ).startswith("[OK]")

        original = decoy.read_bytes()
        original_state = state.read_bytes()

    folder.chmod(mode)

    try:
        status = ZeroDaySOCModules.setup_honeypot(decoy)

        assert status.startswith("[ALERT]"), status

        if registered:
            assert decoy.read_bytes() == original
            assert state.read_bytes() == original_state
        else:
            assert not decoy.exists()
            assert not state.exists()

    finally:
        folder.chmod(0o700)


@pytest.mark.parametrize("scenario", [
    "unsafe_permissions",
    "hardlink",
    "oversized",
    "fifo",
])
def test_invalid_state_rejected_before_read(
    tmp_path, monkeypatch, scenario
):
    import os
    from contextlib import contextmanager
    from soc_modules import ZeroDaySOCModules

    decoy = tmp_path / "decoy.env"
    state = tmp_path / "decoy.env.radar-state"

    assert ZeroDaySOCModules.setup_honeypot(
        decoy
    ).startswith("[OK]")

    if scenario == "unsafe_permissions":
        state.chmod(0o644)

    elif scenario == "hardlink":
        (tmp_path / "alias").hardlink_to(state)

    elif scenario == "oversized":
        state.write_bytes(b"x" * 1024)

    elif scenario == "fifo":
        state.unlink()
        os.mkfifo(state, 0o600)

    identity = state.stat()
    real_fdopen = os.fdopen

    class ReadGuard:
        def __init__(self, stream):
            self.stream = stream

        def __getattr__(self, name):
            return getattr(self.stream, name)

        def read(self, *args, **kwargs):
            raise AssertionError(
                "Unsafe trust record read attempted"
            )

    @contextmanager
    def guarded_fdopen(fd, *args, **kwargs):
        info = os.fstat(fd)

        with real_fdopen(fd, *args, **kwargs) as stream:
            if (
                info.st_dev == identity.st_dev
                and info.st_ino == identity.st_ino
            ):
                yield ReadGuard(stream)
            else:
                yield stream

    with monkeypatch.context() as patch:
        patch.setattr(os, "fdopen", guarded_fdopen)

        status = ZeroDaySOCModules.setup_honeypot(decoy)

    assert status == "[ALERT] Honeypot state invalid."


@pytest.mark.parametrize("registered", [True, False])
@pytest.mark.parametrize("scenario", [
    "ancestor_symlink",
    "ancestor_writable",
])
def test_unsafe_ancestor_rejected(
    tmp_path, registered, scenario
):
    from soc_modules import ZeroDaySOCModules

    ancestor = tmp_path / "ancestor"
    ancestor.mkdir(mode=0o700)

    parent = ancestor / "protected"
    parent.mkdir(mode=0o700)

    decoy = parent / "decoy.env"
    state = parent / "decoy.env.radar-state"

    if registered:
        assert ZeroDaySOCModules.setup_honeypot(
            decoy
        ).startswith("[OK]")

        original = decoy.read_bytes()
        original_state = state.read_bytes()

    candidate = decoy

    if scenario == "ancestor_symlink":
        alias = tmp_path / "alias"
        alias.symlink_to(
            ancestor, target_is_directory=True
        )
        candidate = alias / "protected" / "decoy.env"

    else:
        ancestor.chmod(0o777)

    try:
        status = ZeroDaySOCModules.setup_honeypot(
            candidate
        )

        assert status.startswith("[ALERT]"), status

        if registered:
            assert decoy.read_bytes() == original
            assert state.read_bytes() == original_state
        else:
            assert not decoy.exists()
            assert not state.exists()

    finally:
        ancestor.chmod(0o700)
