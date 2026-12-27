"""Passive Linux neighbor reachability parser."""

import json
import os
import re
import selectors
import shutil
import subprocess
import time
from ipaddress import IPv4Address

from .arp_parser import Neighbor


MAX_STATE_JSON = 512 * 1024

VALID_STATES = {
    "REACHABLE", "STALE", "DELAY", "PROBE",
    "FAILED", "INCOMPLETE", "PERMANENT", "NOARP",
}


def parse_neighbor_states(text: str) -> dict[Neighbor, str]:
    if not isinstance(text, str) or len(text) > MAX_STATE_JSON:
        return {}

    try:
        rows = json.loads(text)
    except (ValueError, RecursionError):
        return {}

    if not isinstance(rows, list):
        return {}

    result = {}
    conflicts = set()

    for row in rows:
        if not isinstance(row, dict):
            continue

        ip = row.get("dst")
        interface = row.get("dev")
        mac = row.get("lladdr")
        states = row.get("state")

        if not all(isinstance(value, str) for value in (ip, interface, mac)):
            continue

        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface):
            continue

        if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac):
            continue

        mac = mac.lower()

        if mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
            continue

        if not isinstance(states, list) or len(states) != 1:
            continue

        state = states[0]

        if not isinstance(state, str) or state.upper() not in VALID_STATES:
            continue

        try:
            neighbor = Neighbor(str(IPv4Address(ip)), mac, interface)
        except ValueError:
            continue

        state = state.upper()

        if neighbor in conflicts:
            continue

        if neighbor in result and result[neighbor] != state:
            result.pop(neighbor)
            conflicts.add(neighbor)
        else:
            result[neighbor] = state

    return result


def _read_bounded_stdout(
    command, *, max_bytes, timeout, env
) -> bytes:
    deadline = time.monotonic() + timeout
    output = bytearray()

    with subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
        bufsize=0,
    ) as process:
        try:
            with selectors.DefaultSelector() as selector:
                fd = process.stdout.fileno()
                selector.register(fd, selectors.EVENT_READ)

                while True:
                    remaining = deadline - time.monotonic()

                    if remaining <= 0 or not selector.select(remaining):
                        raise subprocess.TimeoutExpired(command, timeout)

                    chunk = os.read(
                        fd,
                        min(65536, max_bytes + 1 - len(output)),
                    )

                    if not chunk:
                        break

                    output.extend(chunk)

                    if len(output) > max_bytes:
                        raise ValueError("Neighbor state output exceeds limit")

            remaining = deadline - time.monotonic()

            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, timeout)

            returncode = process.wait(timeout=remaining)

            if returncode != 0:
                raise subprocess.CalledProcessError(returncode, command)

            return bytes(output)

        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def read_neighbor_states() -> dict[Neighbor, str]:
    trusted_path = "/usr/sbin:/usr/bin:/sbin:/bin"

    executable = shutil.which("ip", path=trusted_path)

    if executable is None:
        return {}

    try:
        output = _read_bounded_stdout(
            [executable, "-j", "-4", "neigh", "show"],
            max_bytes=MAX_STATE_JSON,
            timeout=1.0,
            env={"PATH": trusted_path, "LC_ALL": "C"},
        )

        if len(output) > MAX_STATE_JSON:
            return {}

        return parse_neighbor_states(
            output.decode("utf-8")
        )

    except (OSError, subprocess.SubprocessError, ValueError):
        return {}
