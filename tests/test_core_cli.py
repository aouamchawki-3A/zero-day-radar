import os
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_print_decoy_path(tmp_path):
    subprocess.run(["make", "core"], cwd=ROOT, check=True)

    config = tmp_path / "radar.conf"
    decoy = tmp_path / "decoy.txt"
    config.write_text(f"DECOY_PATH={decoy}\n")

    env = os.environ.copy()
    env["RADAR_CONF_PATH"] = str(config)
    env.pop("RADAR_MONITOR_PATH", None)

    result = subprocess.run(
        [str(ROOT / "build/radar_core"), "--print-decoy-path"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=5
    )

    assert result.returncode == 0
    assert result.stdout.strip() == str(decoy)
    assert not decoy.exists()


def test_unknown_option(tmp_path):
    subprocess.run(["make", "core"], cwd=ROOT, check=True)

    config = tmp_path / "radar.conf"
    config.write_text("")

    env = os.environ.copy()
    env["RADAR_CONF_PATH"] = str(config)
    env.pop("RADAR_MONITOR_PATH", None)

    result = subprocess.run(
        [str(ROOT / "build/radar_core"), "--invalid-option"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=5
    )

    assert result.returncode == 2
    assert "Unknown option" in result.stderr
    assert not (tmp_path / "--invalid-option").exists()


def test_decoy_env_override(tmp_path):
    subprocess.run(["make", "core"], cwd=ROOT, check=True)

    config = tmp_path / "radar.conf"
    decoy = tmp_path / "config.txt"
    override = tmp_path / "override.txt"

    config.write_text(f"DECOY_PATH={decoy}\n")

    env = os.environ.copy()
    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_MONITOR_PATH"] = str(override)

    result = subprocess.run(
        [str(ROOT / "build/radar_core"), "--print-decoy-path"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=5
    )

    assert result.returncode == 0
    assert result.stdout.strip() == str(override)
    assert not decoy.exists()
    assert not override.exists()
