import json
import os
import subprocess
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_entropy_integration(tmp_path):
    subprocess.run(["make", "core"], cwd=ROOT, check=True)

    scan = tmp_path / "scan"
    scan.mkdir()

    config = tmp_path / "radar.conf"
    events = tmp_path / "events.jsonl"
    log = tmp_path / "engine.log"
    decoy = tmp_path / "decoy.txt"

    config.write_text(
        f"SCAN_PATH={scan}\n"
        "SCAN_INTERVAL=1\n"
        "ENTROPY_THRESHOLD=7.5\n"
        f"LOG_FILE={tmp_path / 'radar.log'}\n"
        f"DECOY_PATH={decoy}\n"
    )

    env = os.environ.copy()
    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(ROOT / "rules.txt")

    def read_alerts():
        lines = events.read_text().splitlines(keepends=True)
        records = [
            json.loads(line)
            for line in lines if line.endswith("\n")
        ]
        return [
            e for e in records
            if e.get("event") == "high_entropy"
        ]

    with events.open("w") as out, log.open("w") as err:
        proc = subprocess.Popen(
            [str(ROOT / "build/radar_core"), str(decoy)],
            cwd=ROOT,
            env=env,
            stdout=out,
            stderr=err,
        )

        def wait_for(condition, timeout=15):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                assert proc.poll() is None, log.read_text()
                if condition():
                    return
                time.sleep(0.2)
            raise AssertionError(log.read_text())

        try:
            wait_for(
                lambda: "Entropy scanner on" in log.read_text()
            )
            time.sleep(2)

            normal = scan / "normal.bin"
            high = scan / "high_entropy.bin"

            normal.write_bytes(b"A" * 65536)
            secrets = (
                b"SYNTHETIC_PRIVATE_USERNAME",
                b"SYNTHETIC_PRIVATE_PASSWORD",
                b"SYNTHETIC_PRIVATE_TOKEN",
                b"private-user@example.test",
                b"eyJhbGciOiJub25lIn0.eyJleHAiOjF9.",
            )

            high.write_bytes(
                bytes(range(256)) * 256
                + b"\\n".join(secrets)
            )

            wait_for(lambda: len(read_alerts()) >= 1)

            alerts = read_alerts()
            assert len(alerts) == 1
            assert alerts[0]["source"] == "scanner"
            assert alerts[0]["level"] == "MEDIUM"
            assert str(high) in alerts[0]["detail"]
            assert "entropy 8.00" in alerts[0]["detail"]

            time.sleep(3)
            assert len(read_alerts()) == 1

            high.touch()
            wait_for(lambda: len(read_alerts()) >= 2)

            time.sleep(2)
            alerts = read_alerts()
            assert len(alerts) == 2
            assert all(str(high) in e["detail"] for e in alerts)

        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

        assert proc.returncode == 0
        assert "Shutting down" in log.read_text()

        # Positive evidence: the persistent log
        # must contain actual detection events.
        persistent = tmp_path / "radar.log"

        assert persistent.is_file()

        raw_log = persistent.read_bytes()
        raw_stdout = events.read_bytes()
        raw_stderr = log.read_bytes()

        assert raw_log
        assert raw_log == raw_stdout

        records = [
            json.loads(line)
            for line in raw_log.splitlines()
        ]

        assert any(
            e["source"] == "scanner"
            and e["event"] == "high_entropy"
            and str(high) in e["detail"]
            for e in records
        )

        for secret in secrets:
            assert secret not in raw_log
            assert secret not in raw_stdout
            assert secret not in raw_stderr


def test_entropy_excludes_decoy(tmp_path):
    subprocess.run(["make", "core"], cwd=ROOT, check=True)

    scan = tmp_path / "scan"
    scan.mkdir(mode=0o700)

    decoy = scan / "decoy.txt"
    alias = scan / "decoy_alias.txt"
    control = scan / "control.bin"

    data = bytes(range(256)) * 256

    config = tmp_path / "radar.conf"
    events = tmp_path / "events.jsonl"
    log = tmp_path / "engine.log"

    config.write_text(
        f"SCAN_PATH={scan}\n"
        "SCAN_INTERVAL=1\n"
        "ENTROPY_THRESHOLD=7.5\n"
        f"DECOY_PATH={decoy}\n"
    )

    env = os.environ.copy()
    env.pop("RADAR_MONITOR_PATH", None)
    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(ROOT / "rules.txt")

    def records():
        return [
            json.loads(line)
            for line in events.read_text().splitlines(
                keepends=True
            )
            if line.endswith("\n")
        ]

    with events.open("w") as out, log.open("w") as err:
        proc = subprocess.Popen(
            [str(ROOT / "build/radar_core"), str(decoy)],
            cwd=ROOT,
            env=env,
            stdout=out,
            stderr=err
        )

        def wait_for(condition, timeout=15):
            deadline = time.monotonic() + timeout

            while time.monotonic() < deadline:
                assert proc.poll() is None, log.read_text()

                if condition():
                    return

                time.sleep(0.1)

            raise AssertionError(log.read_text())

        try:
            wait_for(
                lambda: "Entropy scanner on" in log.read_text()
            )

            time.sleep(2)

            assert decoy.is_file()
            assert decoy.stat().st_nlink == 1

            os.link(decoy, alias)
            alias.write_bytes(data)

            assert decoy.samefile(alias)
            assert decoy.stat().st_nlink == 2

            control.write_bytes(data)

            wait_for(lambda: any(
                e["event"] == "high_entropy"
                and str(control) in e["detail"]
                for e in records()
            ))

            time.sleep(2)

            for e in records():
                if e["event"] == "high_entropy":
                    assert str(decoy) not in e["detail"]
                    assert str(alias) not in e["detail"]

                assert not (
                    e["source"] == "decoy"
                    and e["event"] in ("open", "access")
                ), e

            # External read must still trigger an alert.
            decoy.read_bytes()

            wait_for(lambda: any(
                e["source"] == "decoy"
                and e["event"] == "access"
                and e["level"] == "HIGH"
                and e["rule"] == "decoy_read"
                for e in records()
            ))

        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

        assert proc.returncode == 0
