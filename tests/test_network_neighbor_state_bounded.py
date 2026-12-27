import subprocess
import sys

import pytest

from python.network_radar import neighbor_state


@pytest.mark.parametrize("size,limit", [
    (0, 64),
    (64, 64),
    (131072, 131072),
])
def test_bounded_reader_accepts_valid_output(size, limit):
    output = neighbor_state._read_bounded_stdout(
        [
            sys.executable,
            "-c",
            f"import sys; sys.stdout.buffer.write(b'x' * {size})",
        ],
        max_bytes=limit,
        timeout=3.0,
        env={"LC_ALL": "C"},
    )

    assert output == b"x" * size


@pytest.mark.parametrize("code,error,timeout", [
    (
        "import sys,time; "
        "sys.stdout.buffer.write(b'x' * 65); "
        "sys.stdout.flush(); time.sleep(10)",
        ValueError,
        3.0,
    ),
    (
        "import time; time.sleep(10)",
        subprocess.TimeoutExpired,
        0.25,
    ),
])
def test_bounded_reader_stops_child(
    monkeypatch, code, error, timeout
):
    real_popen = subprocess.Popen
    processes = []

    def track_process(*args, **kwargs):
        process = real_popen(*args, **kwargs)
        processes.append(process)
        return process

    monkeypatch.setattr(
        neighbor_state.subprocess, "Popen", track_process
    )

    with pytest.raises(error):
        neighbor_state._read_bounded_stdout(
            [sys.executable, "-c", code],
            max_bytes=64,
            timeout=timeout,
            env={"LC_ALL": "C"},
        )

    assert len(processes) == 1
    assert processes[0].returncode is not None


def test_bounded_reader_rejects_failed_process():
    with pytest.raises(subprocess.CalledProcessError):
        neighbor_state._read_bounded_stdout(
            [sys.executable, "-c", "raise SystemExit(1)"],
            max_bytes=64,
            timeout=3.0,
            env={"LC_ALL": "C"},
        )
