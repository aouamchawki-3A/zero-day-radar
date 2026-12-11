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


def test_decoy_parent_watch_loss(tmp_path):
    import json
    import time

    subprocess.run(["make", "core"], cwd=ROOT, check=True)

    folder = tmp_path / "watched"
    folder.mkdir(mode=0o700)

    decoy = folder / "decoy.txt"
    config = tmp_path / "radar.conf"
    events = tmp_path / "events.jsonl"
    log = tmp_path / "engine.log"

    config.write_text(f"DECOY_PATH={decoy}\n")

    env = os.environ.copy()
    env.pop("RADAR_MONITOR_PATH", None)
    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(ROOT / "rules.txt")

    with events.open("w") as out, log.open("w") as err:
        proc = subprocess.Popen(
            [str(ROOT / "build/radar_core"), str(decoy)],
            cwd=ROOT,
            env=env,
            stdout=out,
            stderr=err
        )

        try:
            deadline = time.monotonic() + 10

            while "watching decoy:" not in log.read_text():
                assert proc.poll() is None, log.read_text()
                assert time.monotonic() < deadline
                time.sleep(0.1)

            folder.rename(tmp_path / "original")
            folder.mkdir(mode=0o700)

            deadline = time.monotonic() + 5

            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                time.sleep(0.1)

            records = [
                json.loads(line)
                for line in events.read_text().splitlines(
                    keepends=True
                )
                if line.endswith("\n")
            ]

            assert any(
                e["source"] == "decoy"
                and e["event"] == "watch_lost"
                and e["level"] == "HIGH"
                for e in records
            ), records

            assert proc.poll() is not None
            assert proc.returncode != 0

        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)


import pytest


@pytest.fixture(scope="module")
def fault_core(tmp_path_factory):
    folder = tmp_path_factory.mktemp("fault_core")
    wrapper = folder / "fault.cpp"
    binary = folder / "radar_core"

    wrapper.write_text(r'''
#include <poll.h>
#include <sys/inotify.h>
#include <unistd.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <sys/stat.h>
#include <filesystem>

static int watched_fd = -1;
static bool overflow_delivered = false;


extern "C" int __real_fsync(int fd);

extern "C" int __wrap_fsync(int fd) {

    const char* faultMode =
        std::getenv("RADAR_TEST_FAULT");

    const char* statePath =
        std::getenv("RADAR_TEST_TRUST_STATE");

    static bool syncFailureInjected = false;

    if (!syncFailureInjected &&
        faultMode && statePath &&
        !std::strcmp(
            faultMode, "startup_pending_fsync_error")) {

        const std::filesystem::path state(statePath);

        const std::string pending =
            state.string() + ".pending";

        struct stat current{}, parentInfo{};
        struct stat stateInfo{}, markerInfo{};

        if (fstat(fd, &current) == 0 &&
            S_ISDIR(current.st_mode) &&
            stat(state.parent_path().c_str(),
                 &parentInfo) == 0 &&
            current.st_dev == parentInfo.st_dev &&
            current.st_ino == parentInfo.st_ino &&
            lstat(state.c_str(), &stateInfo) == 0 &&
            lstat(pending.c_str(), &markerInfo) < 0 &&
            errno == ENOENT) {

            syncFailureInjected = true;

            std::fprintf(stderr,
                "[TEST] Completion fsync failed\n");

            errno = EIO;
            return -1;
        }
    }

    const int result = __real_fsync(fd);

    const char* mode =
        std::getenv("RADAR_TEST_FAULT");

    const char* target =
        std::getenv("RADAR_TEST_DECOY");

    const char* replacement =
        std::getenv("RADAR_TEST_REPLACEMENT");

    static bool injected = false;

    if (result == 0 && !injected &&
        mode && target && replacement &&
        (!std::strcmp(
            mode, "startup_created_decoy_replaced") ||
         !std::strcmp(
            mode, "startup_created_state_replaced"))) {

        struct stat current{}, expected{};

        if (fstat(fd, &current) == 0 &&
            stat(target, &expected) == 0 &&
            S_ISREG(current.st_mode) &&
            current.st_dev == expected.st_dev &&
            current.st_ino == expected.st_ino) {

            if (!std::strcmp(
                    mode,
                    "startup_created_state_replaced")) {

                std::error_code ec;

                if (!std::filesystem::copy_file(
                        target, replacement, ec) ||
                    ec ||
                    chmod(replacement, 0600) != 0)
                    std::abort();
            }

            if (std::rename(replacement, target) != 0)
                std::abort();

            injected = true;

            std::fprintf(stderr,
                "[TEST] Creation race injected\n");
        }
    }

    return result;
}

extern "C" int __real_poll(
    struct pollfd*, nfds_t, int);

extern "C" ssize_t __real_read(
    int, void*, size_t);

extern "C" int __real_inotify_add_watch(int, const char*, uint32_t);

extern "C" int __wrap_inotify_add_watch(int fd, const char* path, uint32_t mask) {
    const char* mode = std::getenv("RADAR_TEST_FAULT");
    const char* parent = std::getenv("RADAR_TEST_TRUST_PARENT");
    const char* state = std::getenv("RADAR_TEST_TRUST_STATE");
    if (mode && parent && state &&
        !std::strcmp(mode, "startup_trust_deleted") &&
        !std::strcmp(path, parent)) {
        if (unlink(state) != 0) std::abort();
    }

    static bool wrongWatchInjected = false;

    const char* alternate =
        std::getenv("RADAR_TEST_ALT_PARENT");

    if (!wrongWatchInjected &&
        mode && parent && alternate &&
        !std::strcmp(
            mode, "startup_wrong_trust_watch") &&
        !std::strcmp(path, parent)) {

        const int wrongWd =
            __real_inotify_add_watch(
                fd, alternate, mask
            );

        if (wrongWd < 0)
            std::abort();

        wrongWatchInjected = true;

        std::fprintf(stderr,
            "[TEST] Wrong trust watch injected\n");

        return wrongWd;
    }

    int wd = __real_inotify_add_watch(fd, path, mask);

    const char* target = std::getenv("RADAR_TEST_DECOY");
    const char* folder = std::getenv("RADAR_TEST_DECOY_PARENT");
    const char* replacement = std::getenv("RADAR_TEST_REPLACEMENT");

    if (wd >= 0 && mode && target && folder &&
        !std::strcmp(path, folder)) {

        if (!std::strcmp(mode, "startup_decoy_deleted")) {
            if (unlink(target) != 0)
                std::abort();
        }

        if (!std::strcmp(mode, "startup_decoy_replaced")) {
            if (!replacement ||
                std::rename(replacement, target) != 0)
                std::abort();
        }
    }

    return wd;
}

extern "C" int __wrap_poll(
    struct pollfd* fds, nfds_t n, int timeout) {

    const char* mode = std::getenv("RADAR_TEST_FAULT");

    if (!mode || n != 1 || timeout != 1000 || !std::strncmp(mode, "startup_", 8))
        return __real_poll(fds, n, timeout);

    if (overflow_delivered &&
        !std::strcmp(mode, "overflow"))
        return __real_poll(fds, n, timeout);

    watched_fd = fds[0].fd;

    if (!std::strcmp(mode, "poll_error")) {
        errno = EIO;
        return -1;
    }

    if (!std::strcmp(mode, "pollerr"))
        fds[0].revents = POLLERR;
    else if (!std::strcmp(mode, "pollhup"))
        fds[0].revents = POLLHUP;
    else if (!std::strcmp(mode, "pollnval"))
        fds[0].revents = POLLNVAL;
    else if (!std::strcmp(mode, "no_pollin"))
        fds[0].revents = POLLOUT;
    else
        fds[0].revents = POLLIN;

    return 1;
}

extern "C" ssize_t __wrap_read(
    int fd, void* buf, size_t size) {

    const char* mode = std::getenv("RADAR_TEST_FAULT");

    if (mode && fd == watched_fd) {
        if (!std::strcmp(mode, "overflow") &&
            !overflow_delivered) {
            struct inotify_event event{};
            event.wd = -1;
            event.mask = IN_Q_OVERFLOW;

            if (size < sizeof(event)) {
                errno = EINVAL;
                return -1;
            }

            std::memcpy(buf, &event, sizeof(event));
            overflow_delivered = true;
            return sizeof(event);
        }

        if (!std::strcmp(mode, "read_error")) {
            errno = EIO;
            return -1;
        }

        if (!std::strcmp(mode, "read_eof"))
            return 0;
    }

    ssize_t result = __real_read(fd, buf, size);

    const char* state = std::getenv(
        "RADAR_TEST_TRUST_STATE");
    const char* target = std::getenv(
        "RADAR_TEST_DECOY");
    const char* replacement = std::getenv(
        "RADAR_TEST_REPLACEMENT");
    const char* trigger = std::getenv(
        "RADAR_TEST_STATE_READ_NUMBER");

    static int stateReads = 0;

    if (result == 0 && mode && state &&
        target && trigger &&
        (!std::strcmp(mode, "startup_trust_decoy_deleted") ||
         !std::strcmp(mode, "startup_trust_decoy_replaced"))) {

        struct stat current{}, expected{};

        if (fstat(fd, &current) == 0 &&
            stat(state, &expected) == 0 &&
            current.st_dev == expected.st_dev &&
            current.st_ino == expected.st_ino) {

            ++stateReads;

            if (stateReads == std::atoi(trigger)) {
                if (!std::strcmp(
                        mode, "startup_trust_decoy_deleted")) {
                    if (unlink(target) != 0)
                        std::abort();
                } else {
                    if (!replacement ||
                        std::rename(replacement, target) != 0)
                        std::abort();
                }

                std::fprintf(stderr,
                    "[TEST] Trust race injected\n");
            }
        }
    }

    return result;
}
''')

    subprocess.run([
        "g++", "-std=c++17", "-O2", "-I.",
        str(ROOT / "src/radar_core.cpp"),
        str(wrapper),
        "-pthread",
        "-Wl,--wrap=poll",
        "-Wl,--wrap=read",
        "-Wl,--wrap=fsync",
        "-Wl,--wrap=inotify_add_watch",
        "-o", str(binary)
    ], cwd=ROOT, check=True)

    return binary


@pytest.mark.parametrize("mode, diagnostic", [
    ("poll_error", "poll:"),
    ("pollerr", "poll revents:"),
    ("pollhup", "poll revents:"),
    ("pollnval", "poll revents:"),
    ("no_pollin", "poll revents:"),
    ("read_error", "read:"),
    ("read_eof", "Unexpected inotify EOF"),
    ("overflow", "inotify queue overflow"),
])
def test_monitor_fault(fault_core, tmp_path,
                       mode, diagnostic):
    import json

    decoy = tmp_path / "decoy.txt"
    config = tmp_path / "radar.conf"

    config.write_text(f"DECOY_PATH={decoy}\n")

    env = os.environ.copy()
    env.pop("RADAR_MONITOR_PATH", None)
    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(ROOT / "rules.txt")
    env["RADAR_TEST_FAULT"] = mode

    result = subprocess.run(
        [str(fault_core), str(decoy)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=10
    )

    assert result.returncode == 1
    assert diagnostic in result.stderr

    events = [
        json.loads(line)
        for line in result.stdout.splitlines()
    ]

    alerts = [
        e for e in events
        if e["source"] == "decoy"
        and e["event"] in ("watch_lost", "overflow")
    ]

    assert len(alerts) == 1
    assert alerts[0]["event"] == (
        "overflow" if mode == "overflow" else "watch_lost"
    )
    assert alerts[0]["level"] == "HIGH"
    assert alerts[0]["rule"] == "events_lost"
    assert alerts[0]["detail"] == str(decoy)


@pytest.mark.parametrize("scenario", [
    "unchanged",
    "parent_replaced",
    "state_deleted",
    "runtime_state_deleted",
    "runtime_state_modified",
    "runtime_state_permissions",
    "runtime_trust_parent_moved",
    "startup_trust_deleted",
    "state_modified",
    "state_permissions",
    "state_symlink",
    "state_hardlink",
    "decoy_modified",
    "decoy_deleted",
    "decoy_replaced",
])
def test_decoy_restart_parent_trust(tmp_path, scenario, request):
    import time

    subprocess.run(["make", "core"], cwd=ROOT, check=True)

    folder = tmp_path / "protected"
    folder.mkdir(mode=0o700)

    decoy = folder / "decoy.txt"
    config = tmp_path / "radar.conf"
    log = tmp_path / "engine.log"

    trust = tmp_path / "trust"
    trust.mkdir(mode=0o700)
    state = trust / "core.radar-trust"

    config.write_text(
        f"DECOY_PATH={decoy}\n"
        f"DECOY_TRUST_STATE={state}\n"
    )

    env = os.environ.copy()
    env.pop("RADAR_MONITOR_PATH", None)
    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(ROOT / "rules.txt")

    def launch(on_ready=None, settle=0):
        with log.open("w") as err, (tmp_path / "events.jsonl").open("w") as out:
            proc = subprocess.Popen(
                [str(ROOT / "build/radar_core"), str(decoy)],
                cwd=tmp_path,
                env=env,
                stdout=out,
                stderr=err
            )

            try:
                deadline = time.monotonic() + 10

                while time.monotonic() < deadline:
                    code = proc.poll()

                    if code is not None:
                        return code

                    if "watching decoy:" in log.read_text():
                        if on_ready is not None:
                            on_ready()
                            return proc.wait(timeout=5)
                        if settle:
                            time.sleep(settle)
                            return proc.poll()
                        return None

                    time.sleep(0.1)

                raise AssertionError(log.read_text())

            finally:
                if proc.poll() is None:
                    proc.terminate()

                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)

    assert launch() not in (None, 0)
    assert not decoy.exists()

    enrolled = subprocess.run(
        [str(ROOT / "build/radar_core"), "--enroll-decoy"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=5
    )

    assert enrolled.returncode == 0, enrolled.stderr
    assert state.is_file()
    assert state.stat().st_mode & 0o777 == 0o600
    assert decoy.is_file()

    assert launch() is None

    if scenario == "startup_trust_deleted":
        binary = request.getfixturevalue("fault_core")
        env["RADAR_TEST_FAULT"] = scenario
        env["RADAR_TEST_TRUST_PARENT"] = str(trust)
        env["RADAR_TEST_TRUST_STATE"] = str(state)
        result = subprocess.run([str(binary), str(decoy)], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10)
        assert result.returncode == 1
        assert not state.exists()
        assert decoy.is_file()
        assert "watching decoy:" not in result.stderr
        import json
        events = [json.loads(line) for line in result.stdout.splitlines()]
        assert any(e["event"] == "trust_invalid" and e["level"] == "HIGH" for e in events)
        return

    if scenario == "runtime_trust_parent_moved":
        assert launch(on_ready=lambda: trust.rename(tmp_path / "trust_moved")) == 1
        import json
        events = [json.loads(line) for line in (tmp_path / "events.jsonl").read_text().splitlines()]
        assert any(e["source"] == "decoy" and e["event"] == "trust_invalid" and e["level"] == "HIGH" for e in events)
        return

    if scenario == "runtime_state_permissions":
        assert launch(on_ready=lambda: state.chmod(0o644)) == 1
        import json
        events = [json.loads(line) for line in (tmp_path / "events.jsonl").read_text().splitlines()]
        assert any(e["source"] == "decoy" and e["event"] == "trust_invalid" and e["level"] == "HIGH" for e in events)
        return

    if scenario == "runtime_state_modified":
        assert launch(on_ready=lambda: state.write_bytes(b"TAMPERED")) == 1
        import json
        events = [json.loads(line) for line in (tmp_path / "events.jsonl").read_text().splitlines()]
        assert any(e["source"] == "decoy" and e["event"] == "trust_invalid" and e["level"] == "HIGH" for e in events)
        return

    if scenario == "runtime_state_deleted":
        assert launch(on_ready=state.unlink) == 1
        import json
        events = [json.loads(line) for line in (tmp_path / "events.jsonl").read_text().splitlines()]
        assert any(e["source"] == "decoy" and e["event"] == "trust_invalid" and e["level"] == "HIGH" for e in events)
        assert not state.exists()
        assert decoy.is_file()
        return

    if scenario == "unchanged":
        assert launch(settle=2) is None
        import json
        events = [json.loads(line) for line in (tmp_path / "events.jsonl").read_text().splitlines()]
        assert not any(e["source"] == "decoy" for e in events), events
        return

    if scenario == "state_deleted":
        state.unlink()
        assert launch() not in (None, 0)
        assert decoy.is_file()
        assert not state.exists()
        return

    if scenario in (
        "state_modified",
        "state_permissions",
        "state_symlink",
        "state_hardlink",
        "decoy_modified",
        "decoy_deleted",
        "decoy_replaced",
    ):
        if scenario == "state_modified":
            state.write_bytes(b"INVALID STATE")

        elif scenario == "state_permissions":
            state.chmod(0o644)

        elif scenario == "state_symlink":
            backup = trust / "backup"
            state.rename(backup)
            state.symlink_to(backup)

        elif scenario == "state_hardlink":
            os.link(state, trust / "alias")

        elif scenario == "decoy_modified":
            decoy.write_bytes(b"TAMPERED")

        elif scenario == "decoy_deleted":
            decoy.unlink()

        elif scenario == "decoy_replaced":
            backup = folder / "backup"
            decoy.rename(backup)
            decoy.write_bytes(backup.read_bytes())
            decoy.chmod(0o600)

        result = subprocess.run(
            [str(ROOT / "build/radar_core"), str(decoy)],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=5
        )

        import json

        assert result.returncode == 1

        alerts = [
            json.loads(line)
            for line in result.stdout.splitlines()
        ]

        assert any(
            e["source"] == "decoy"
            and e["event"] == "trust_invalid"
            and e["level"] == "HIGH"
            for e in alerts
        )

        if scenario == "decoy_deleted":
            assert not decoy.exists()

        return

    original = tmp_path / "original"
    folder.rename(original)
    folder.mkdir(mode=0o700)

    code = launch()

    assert not decoy.exists(), (
        "Decoy recreated inside replaced directory"
    )

    assert code is not None
    assert code != 0
    assert (original / "decoy.txt").is_file()


@pytest.mark.parametrize("scenario", [
    "modified_content",
    "unsafe_permissions",
    "hardlink",
    "symlink",
    "fifo",
])
def test_default_decoy_security(tmp_path, scenario):
    import time

    subprocess.run(
        ["make", "core"], cwd=ROOT, check=True
    )

    bait = (
        b"decoy-user:NOT-A-REAL-CREDENTIAL\n"
        b"backup-user:NOT-A-REAL-CREDENTIAL\n"
    )

    decoy = tmp_path / "decoy.txt"
    alias = tmp_path / "alias.txt"
    config = tmp_path / "radar.conf"
    diagnostic = tmp_path / "diagnostic.log"

    if scenario == "symlink":
        alias.write_bytes(bait)
        alias.chmod(0o600)
        decoy.symlink_to(alias)

    elif scenario == "fifo":
        os.mkfifo(decoy, 0o600)

    else:
        decoy.write_bytes(
            b"TAMPERED"
            if scenario == "modified_content"
            else bait
        )

        decoy.chmod(
            0o644
            if scenario == "unsafe_permissions"
            else 0o600
        )

        if scenario == "hardlink":
            alias.hardlink_to(decoy)

    config.write_text(f"DECOY_PATH={decoy}\n")

    env = os.environ.copy()
    env.pop("RADAR_MONITOR_PATH", None)
    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(ROOT / "rules.txt")

    started = False

    with diagnostic.open("w") as err:
        proc = subprocess.Popen(
            [str(ROOT / "build/radar_core"), str(decoy)],
            cwd=tmp_path,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=err
        )

        try:
            deadline = time.monotonic() + 5

            while proc.poll() is None:
                if "watching decoy:" in diagnostic.read_text():
                    started = True
                    break

                assert time.monotonic() < deadline
                time.sleep(0.05)

        finally:
            if proc.poll() is None:
                proc.terminate()

                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    assert not started, (
        f"Unsafe decoy accepted: {scenario}"
    )

    assert "watching decoy:" not in diagnostic.read_text()
    assert proc.returncode != 0

    if scenario == "modified_content":
        assert decoy.read_bytes() == b"TAMPERED"

    if scenario == "unsafe_permissions":
        assert decoy.stat().st_mode & 0o777 == 0o644

    if scenario == "hardlink":
        assert decoy.stat().st_nlink == 2
        assert alias.read_bytes() == bait

    if scenario == "symlink":
        assert decoy.is_symlink()
        assert alias.read_bytes() == bait


@pytest.mark.parametrize("mode", [
    "default",
    "enrollment",
    "persistent",
])
@pytest.mark.parametrize("scenario", [
    "ancestor_symlink",
    "ancestor_writable",
])
def test_core_unsafe_ancestor(
    tmp_path, mode, scenario
):
    import time

    subprocess.run(
        ["make", "core"], cwd=ROOT, check=True
    )

    ancestor = tmp_path / "ancestor"
    ancestor.mkdir(mode=0o700)

    parent = ancestor / "protected"
    parent.mkdir(mode=0o700)

    trust = tmp_path / "trust"
    trust.mkdir(mode=0o700)

    decoy = parent / "decoy.txt"
    state = trust / "core.state"
    config = tmp_path / "radar.conf"
    diagnostic = tmp_path / "diagnostic.log"

    binary = str(ROOT / "build/radar_core")

    env = os.environ.copy()
    env.pop("RADAR_MONITOR_PATH", None)
    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(ROOT / "rules.txt")

    def configure(target):
        content = f"DECOY_PATH={target}\n"

        if mode != "default":
            content += f"DECOY_TRUST_STATE={state}\n"

        config.write_text(content)

    configure(decoy)

    if mode == "persistent":
        result = subprocess.run(
            [binary, "--enroll-decoy"],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=5
        )

        assert result.returncode == 0, result.stderr

        original = decoy.read_bytes()
        original_state = state.read_bytes()

    candidate = decoy

    if scenario == "ancestor_symlink":
        alias = tmp_path / "alias"
        alias.symlink_to(
            ancestor, target_is_directory=True
        )
        candidate = alias / "protected" / "decoy.txt"

    else:
        ancestor.chmod(0o777)

    configure(candidate)

    try:
        if mode == "enrollment":
            result = subprocess.run(
                [binary, "--enroll-decoy"],
                cwd=tmp_path,
                env=env,
                capture_output=True,
                text=True,
                timeout=5
            )

            assert result.returncode != 0

        else:
            started = False

            with diagnostic.open("w") as err:
                proc = subprocess.Popen(
                    [binary],
                    cwd=tmp_path,
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=err
                )

                try:
                    deadline = time.monotonic() + 5

                    while proc.poll() is None:
                        if (
                            "watching decoy:"
                            in diagnostic.read_text()
                        ):
                            started = True
                            break

                        assert time.monotonic() < deadline
                        time.sleep(0.05)

                finally:
                    if proc.poll() is None:
                        proc.terminate()

                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=5)

            assert not started, "Unsafe path accepted"
            assert proc.returncode != 0
            assert (
                "watching decoy:"
                not in diagnostic.read_text()
            )

        if mode == "persistent":
            assert decoy.read_bytes() == original
            assert state.read_bytes() == original_state

        else:
            assert not decoy.exists()
            assert not state.exists()

    finally:
        ancestor.chmod(0o700)



@pytest.mark.parametrize("scenario", [
    "startup_decoy_deleted",
    "startup_decoy_replaced",
])
def test_default_startup_decoy_race(
    fault_core, tmp_path, scenario
):
    import json
    import time

    folder = tmp_path / "protected"
    folder.mkdir(mode=0o700)

    decoy = folder / "decoy.txt"
    replacement = tmp_path / "replacement.txt"
    config = tmp_path / "radar.conf"
    diagnostic = tmp_path / "diagnostic.log"
    events = tmp_path / "events.jsonl"

    bait = (
        b"decoy-user:NOT-A-REAL-CREDENTIAL\n"
        b"backup-user:NOT-A-REAL-CREDENTIAL\n"
    )

    decoy.write_bytes(bait)
    decoy.chmod(0o600)

    original_inode = decoy.stat().st_ino

    replacement.write_bytes(bait)
    replacement.chmod(0o600)

    config.write_text(f"DECOY_PATH={decoy}\n")

    env = os.environ.copy()
    env.pop("RADAR_MONITOR_PATH", None)
    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(ROOT / "rules.txt")
    env["RADAR_TEST_FAULT"] = scenario
    env["RADAR_TEST_DECOY"] = str(decoy)
    env["RADAR_TEST_DECOY_PARENT"] = str(folder)
    env["RADAR_TEST_REPLACEMENT"] = str(replacement)

    started = False

    with diagnostic.open("w") as err, events.open("w") as out:
        proc = subprocess.Popen(
            [str(fault_core), str(decoy)],
            cwd=tmp_path,
            env=env,
            stdout=out,
            stderr=err
        )

        try:
            deadline = time.monotonic() + 5

            while proc.poll() is None:
                if "watching decoy:" in diagnostic.read_text():
                    started = True
                    break

                assert time.monotonic() < deadline
                time.sleep(0.05)

        finally:
            if proc.poll() is None:
                proc.terminate()

                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    if scenario == "startup_decoy_deleted":
        assert not decoy.exists()
    else:
        assert decoy.read_bytes() == bait
        assert decoy.stat().st_ino != original_inode

    assert not started, "Changed decoy accepted"
    assert "watching decoy:" not in diagnostic.read_text()
    assert proc.returncode != 0

    records = [
        json.loads(line)
        for line in events.read_text().splitlines()
    ]

    assert any(
        e["source"] == "decoy"
        and e["event"] == "watch_lost"
        and e["level"] == "HIGH"
        for e in records
    )



@pytest.mark.parametrize("enroll", [True, False])
@pytest.mark.parametrize("scenario", [
    "startup_trust_decoy_deleted",
    "startup_trust_decoy_replaced",
])
def test_persistent_trust_final_race(
    fault_core, tmp_path, enroll, scenario
):
    import json
    import time

    folder = tmp_path / "protected"
    folder.mkdir(mode=0o700)

    trust = tmp_path / "trust"
    trust.mkdir(mode=0o700)

    decoy = folder / "decoy.txt"
    state = trust / "core.state"
    replacement = tmp_path / "replacement.txt"
    config = tmp_path / "radar.conf"
    diagnostic = tmp_path / "diagnostic.log"
    events = tmp_path / "events.jsonl"

    bait = (
        b"decoy-user:NOT-A-REAL-CREDENTIAL\n"
        b"backup-user:NOT-A-REAL-CREDENTIAL\n"
    )

    replacement.write_bytes(bait)
    replacement.chmod(0o600)

    config.write_text(
        f"DECOY_PATH={decoy}\n"
        f"DECOY_TRUST_STATE={state}\n"
    )

    env = os.environ.copy()
    env.pop("RADAR_MONITOR_PATH", None)
    env.pop("RADAR_TEST_FAULT", None)
    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(ROOT / "rules.txt")

    if not enroll:
        result = subprocess.run(
            [str(fault_core), "--enroll-decoy"],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=5
        )

        assert result.returncode == 0, result.stderr
        original_state = state.read_bytes()

    env["RADAR_TEST_FAULT"] = scenario
    env["RADAR_TEST_TRUST_STATE"] = str(state)
    env["RADAR_TEST_DECOY"] = str(decoy)
    env["RADAR_TEST_REPLACEMENT"] = str(replacement)
    env["RADAR_TEST_STATE_READ_NUMBER"] = (
        "1" if enroll else "2"
    )

    args = [str(fault_core)]

    if enroll:
        args.append("--enroll-decoy")

    with diagnostic.open("w") as err, events.open("w") as out:
        proc = subprocess.Popen(
            args,
            cwd=tmp_path,
            env=env,
            stdout=out,
            stderr=err
        )

        try:
            deadline = time.monotonic() + 5

            while proc.poll() is None:
                if "watching decoy:" in diagnostic.read_text():
                    break

                assert time.monotonic() < deadline
                time.sleep(0.05)

        finally:
            if proc.poll() is None:
                proc.terminate()

                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    log = diagnostic.read_text()

    assert "[TEST] Trust race injected" in log

    if scenario.endswith("deleted"):
        assert not decoy.exists()
    else:
        assert not replacement.exists()
        assert decoy.read_bytes() == bait

    assert "watching decoy:" not in log
    assert "enrollment completed" not in log
    assert proc.returncode == 1

    if not enroll:
        assert state.read_bytes() == original_state

        records = [
            json.loads(line)
            for line in events.read_text().splitlines()
        ]

        assert any(
            e["source"] == "decoy"
            and e["event"] == "trust_invalid"
            and e["level"] == "HIGH"
            for e in records
        )


@pytest.mark.parametrize("scenario", [
    "new_log",
    "symlink",
    "hardlink",
    "unsafe_mode",
    "fifo",
])
def test_core_log_security(tmp_path, scenario):
    import json
    import stat
    import time

    subprocess.run(
        ["make", "core"], cwd=ROOT, check=True
    )

    decoy = tmp_path / "decoy.txt"
    logfile = tmp_path / "radar.log"
    target = tmp_path / "protected.txt"
    config = tmp_path / "radar.conf"
    stdout = tmp_path / "stdout.jsonl"
    stderr = tmp_path / "stderr.txt"

    marker = "SYNTHETIC_PROTECTED_CONTENT"
    target.write_text(marker)
    target.chmod(0o600)

    if scenario == "symlink":
        logfile.symlink_to(target)
    elif scenario == "hardlink":
        os.link(target, logfile)
    elif scenario == "unsafe_mode":
        logfile.write_text(marker)
        logfile.chmod(0o644)
    elif scenario == "fifo":
        os.mkfifo(logfile, 0o600)

    config.write_text(
        f"DECOY_PATH={decoy}\n"
        f"LOG_FILE={logfile}\n"
    )

    env = os.environ.copy()
    env.pop("RADAR_MONITOR_PATH", None)
    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(
        ROOT / "rules.txt"
    )

    def read_events(path):
        if not path.exists():
            return []

        return [
            json.loads(line)
            for line in path.read_text().splitlines(
                keepends=True
            )
            if line.endswith("\n")
        ]

    def decoy_events(path):
        return [
            event for event in read_events(path)
            if event["source"] == "decoy"
            and event["event"] in ("open", "access")
        ]

    with stdout.open("w") as out, \
            stderr.open("w") as err:

        proc = subprocess.Popen(
            [str(ROOT / "build/radar_core"),
             str(decoy)],
            cwd=tmp_path,
            env=env,
            stdout=out,
            stderr=err,
            umask=0
        )

        try:
            deadline = time.monotonic() + 8

            while "watching decoy:" not in stderr.read_text():
                assert proc.poll() is None
                assert time.monotonic() < deadline, (
                    stderr.read_text()
                )
                time.sleep(0.05)

            decoy.read_bytes()

            deadline = time.monotonic() + 5

            while not decoy_events(stdout):
                assert proc.poll() is None
                assert time.monotonic() < deadline
                time.sleep(0.05)

            if scenario == "new_log":
                deadline = time.monotonic() + 5

                while not decoy_events(logfile):
                    assert proc.poll() is None
                    assert time.monotonic() < deadline
                    time.sleep(0.05)

                assert stat.S_IMODE(
                    logfile.stat().st_mode
                ) == 0o600

            else:
                assert "Cannot open LOG_FILE" in (
                    stderr.read_text()
                )

        finally:
            if proc.poll() is None:
                proc.terminate()

                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    assert target.read_text() == marker

    if scenario == "unsafe_mode":
        assert logfile.read_text() == marker
        assert stat.S_IMODE(
            logfile.stat().st_mode
        ) == 0o644

    if scenario == "symlink":
        assert logfile.is_symlink()

    if scenario == "fifo":
        assert stat.S_ISFIFO(
            logfile.lstat().st_mode
        )


@pytest.mark.parametrize("scenario", [
    "missing",
    "existing",
    "symlink",
    "hardlink",
    "unsafe_mode",
    "fifo",
])
def test_core_log_rotation_security(tmp_path, scenario):
    import json
    import stat
    import time

    subprocess.run(
        ["make", "core"], cwd=ROOT, check=True
    )

    decoy = tmp_path / "decoy.txt"
    logfile = tmp_path / "radar.log"
    backup = tmp_path / "radar.log.1"
    target = tmp_path / "protected.txt"
    config = tmp_path / "radar.conf"
    stdout = tmp_path / "stdout.jsonl"
    stderr = tmp_path / "stderr.txt"

    payload = b"S" * (5 * 1024 * 1024 + 1)
    marker = b"SYNTHETIC_PROTECTED_CONTENT"

    logfile.write_bytes(payload)
    logfile.chmod(0o600)

    target.write_bytes(marker)
    target.chmod(0o600)

    if scenario == "existing":
        backup.write_bytes(marker)
        backup.chmod(0o600)
    elif scenario == "symlink":
        backup.symlink_to(target)
    elif scenario == "hardlink":
        os.link(target, backup)
    elif scenario == "unsafe_mode":
        backup.write_bytes(marker)
        backup.chmod(0o644)
    elif scenario == "fifo":
        os.mkfifo(backup, 0o600)

    old_log = logfile.stat()

    old_backup = (
        backup.lstat()
        if scenario != "missing"
        else None
    )

    config.write_text(
        f"DECOY_PATH={decoy}\n"
        f"LOG_FILE={logfile}\n"
    )

    env = os.environ.copy()
    env.pop("RADAR_MONITOR_PATH", None)
    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(
        ROOT / "rules.txt"
    )

    def has_event(path):
        if not path.exists():
            return False

        for line in path.read_text().splitlines(
            keepends=True
        ):
            if not line.endswith("\n"):
                continue

            event = json.loads(line)

            if (
                event["source"] == "decoy"
                and event["event"] in (
                    "open", "access"
                )
            ):
                return True

        return False

    with stdout.open("w") as out, \
            stderr.open("w") as err:

        proc = subprocess.Popen(
            [str(ROOT / "build/radar_core"),
             str(decoy)],
            cwd=tmp_path,
            env=env,
            stdout=out,
            stderr=err,
            umask=0
        )

        try:
            deadline = time.monotonic() + 8

            while "watching decoy:" not in stderr.read_text():
                assert proc.poll() is None
                assert time.monotonic() < deadline
                time.sleep(0.05)

            decoy.read_bytes()

            deadline = time.monotonic() + 5

            while not has_event(stdout):
                assert proc.poll() is None
                assert time.monotonic() < deadline
                time.sleep(0.05)

            if scenario in ("missing", "existing"):
                deadline = time.monotonic() + 5

                while not has_event(logfile):
                    assert proc.poll() is None
                    assert time.monotonic() < deadline
                    time.sleep(0.05)

                assert backup.read_bytes() == payload
                assert backup.stat().st_ino == old_log.st_ino

                assert logfile.stat().st_ino != old_log.st_ino

                assert stat.S_IMODE(
                    logfile.stat().st_mode
                ) == 0o600

                assert stat.S_IMODE(
                    backup.stat().st_mode
                ) == 0o600

                assert "Cannot open LOG_FILE" not in (
                    stderr.read_text()
                )

            else:
                assert "Cannot open LOG_FILE" in (
                    stderr.read_text()
                )

                assert logfile.read_bytes() == payload
                assert logfile.stat().st_ino == old_log.st_ino

                current = backup.lstat()

                assert current.st_ino == old_backup.st_ino
                assert current.st_mode == old_backup.st_mode

                if scenario != "fifo":
                    assert backup.read_bytes() == marker

        finally:
            if proc.poll() is None:
                proc.terminate()

                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    assert target.read_bytes() == marker



@pytest.mark.parametrize("enroll", [False, True])
def test_created_decoy_identity_race(
    fault_core, tmp_path, enroll
):
    import time

    folder = tmp_path / "protected"
    folder.mkdir(mode=0o700)

    trust = tmp_path / "trust"
    trust.mkdir(mode=0o700)

    decoy = folder / "decoy.txt"
    state = trust / "core.state"
    replacement = tmp_path / "replacement.txt"
    config = tmp_path / "radar.conf"
    diagnostic = tmp_path / "diagnostic.log"
    events = tmp_path / "events.jsonl"

    bait = (
        b"decoy-user:NOT-A-REAL-CREDENTIAL\n"
        b"backup-user:NOT-A-REAL-CREDENTIAL\n"
    )

    replacement.write_bytes(bait)
    replacement.chmod(0o600)

    replacement_identity = replacement.stat()

    settings = f"DECOY_PATH={decoy}\n"

    if enroll:
        settings += f"DECOY_TRUST_STATE={state}\n"

    config.write_text(settings)

    env = os.environ.copy()
    env.pop("RADAR_MONITOR_PATH", None)

    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(ROOT / "rules.txt")

    env["RADAR_TEST_FAULT"] = (
        "startup_created_decoy_replaced"
    )

    env["RADAR_TEST_DECOY"] = str(decoy)

    env["RADAR_TEST_REPLACEMENT"] = str(
        replacement
    )

    args = [str(fault_core)]

    if enroll:
        args.append("--enroll-decoy")

    with diagnostic.open("w") as err, \
            events.open("w") as out:

        proc = subprocess.Popen(
            args,
            cwd=tmp_path,
            env=env,
            stdout=out,
            stderr=err
        )

        try:
            deadline = time.monotonic() + 5

            while proc.poll() is None:
                if "watching decoy:" in diagnostic.read_text():
                    break

                assert time.monotonic() < deadline

                time.sleep(0.05)

        finally:
            if proc.poll() is None:
                proc.terminate()

                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    log = diagnostic.read_text()

    assert "[TEST] Creation race injected" in log
    assert not replacement.exists()

    assert decoy.read_bytes() == bait

    actual = decoy.stat()

    assert actual.st_dev == replacement_identity.st_dev
    assert actual.st_ino == replacement_identity.st_ino

    assert "watching decoy:" not in log
    assert "enrollment completed" not in log

    assert proc.returncode == 1

    if enroll:
        assert not state.exists()



@pytest.mark.parametrize("restart", [False, True])
def test_created_trust_state_identity_race(
    fault_core, tmp_path, restart
):
    import stat

    folder = tmp_path / "protected"
    folder.mkdir(mode=0o700)

    trust = tmp_path / "trust"
    trust.mkdir(mode=0o700)

    decoy = folder / "decoy.txt"
    state = trust / "core.state"
    replacement = trust / "replacement.state"
    config = tmp_path / "radar.conf"

    config.write_text(
        f"DECOY_PATH={decoy}\n"
        f"DECOY_TRUST_STATE={state}\n"
    )

    env = os.environ.copy()
    env.pop("RADAR_MONITOR_PATH", None)

    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(
        ROOT / "rules.txt"
    )

    env["RADAR_TEST_FAULT"] = (
        "startup_created_state_replaced"
    )

    env["RADAR_TEST_DECOY"] = str(state)
    env["RADAR_TEST_REPLACEMENT"] = str(
        replacement
    )

    result = subprocess.run(
        [str(fault_core), "--enroll-decoy"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=10
    )

    assert "[TEST] Creation race injected" in (
        result.stderr
    )

    assert result.returncode == 1
    assert "enrollment completed" not in result.stderr

    assert decoy.is_file()
    assert state.is_file()
    assert not replacement.exists()

    assert stat.S_IMODE(
        state.stat().st_mode
    ) == 0o600

    def identity(path):
        info = path.stat()
        return (
            f"{info.st_dev}:{info.st_ino}:"
            f"{info.st_uid}:{info.st_mode}\n"
        )

    expected = (
        "zero-day-radar-trust-v1\n"
        + str(decoy.resolve()) + "\n"
        + identity(folder)
        + identity(decoy)
    )

    assert state.read_text() == expected

    pending = state.with_name(
        state.name + ".pending"
    )

    assert pending.is_file()
    assert stat.S_IMODE(
        pending.stat().st_mode
    ) == 0o600


    if restart:
        import time

        env.pop("RADAR_TEST_FAULT", None)
        env.pop("RADAR_TEST_DECOY", None)
        env.pop("RADAR_TEST_REPLACEMENT", None)

        original_state = state.read_bytes()
        original_decoy = decoy.read_bytes()

        diagnostic = tmp_path / "restart.log"
        events = tmp_path / "restart.jsonl"

        with diagnostic.open("w") as err, \
                events.open("w") as out:

            proc = subprocess.Popen(
                [str(fault_core)],
                cwd=tmp_path,
                env=env,
                stdout=out,
                stderr=err
            )

            try:
                deadline = time.monotonic() + 5

                while proc.poll() is None:
                    if "watching decoy:" in (
                        diagnostic.read_text()
                    ):
                        break

                    assert time.monotonic() < deadline
                    time.sleep(0.05)

            finally:
                if proc.poll() is None:
                    proc.terminate()

                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)

        log = diagnostic.read_text()

        assert "watching decoy:" not in log
        assert proc.returncode == 1

        assert state.read_bytes() == original_state
        assert decoy.read_bytes() == original_decoy




@pytest.mark.parametrize("marker", [
    "absent",
    "regular",
    "symlink",
    "directory",
])
def test_pending_enrollment_lifecycle(
    fault_core, tmp_path, marker
):
    import time

    folder = tmp_path / "protected"
    folder.mkdir(mode=0o700)

    trust = tmp_path / "trust"
    trust.mkdir(mode=0o700)

    decoy = folder / "decoy.txt"
    state = trust / "core.state"
    pending = trust / "core.state.pending"
    config = tmp_path / "radar.conf"
    diagnostic = tmp_path / "diagnostic.log"
    events = tmp_path / "events.jsonl"

    config.write_text(
        f"DECOY_PATH={decoy}\n"
        f"DECOY_TRUST_STATE={state}\n"
    )

    env = os.environ.copy()
    env.pop("RADAR_MONITOR_PATH", None)
    env.pop("RADAR_TEST_FAULT", None)

    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(
        ROOT / "rules.txt"
    )

    result = subprocess.run(
        [str(fault_core), "--enroll-decoy"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=10
    )

    assert result.returncode == 0, result.stderr
    assert "enrollment completed" in result.stderr

    assert decoy.is_file()
    assert state.is_file()
    assert not os.path.lexists(pending)

    original_state = state.read_bytes()
    original_decoy = decoy.read_bytes()

    if marker == "regular":
        pending.write_text("SYNTHETIC_PENDING")
        pending.chmod(0o600)

    elif marker == "symlink":
        pending.symlink_to(
            trust / "missing-target"
        )

    elif marker == "directory":
        pending.mkdir(mode=0o700)

    before = (
        pending.lstat()
        if marker != "absent"
        else None
    )

    with diagnostic.open("w") as err, \
            events.open("w") as out:

        proc = subprocess.Popen(
            [str(fault_core)],
            cwd=tmp_path,
            env=env,
            stdout=out,
            stderr=err
        )

        try:
            deadline = time.monotonic() + 5

            while proc.poll() is None:
                if "watching decoy:" in (
                    diagnostic.read_text()
                ):
                    break

                assert time.monotonic() < deadline
                time.sleep(0.05)

        finally:
            if proc.poll() is None:
                proc.terminate()

                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    log = diagnostic.read_text()

    if marker == "absent":
        assert "watching decoy:" in log
        assert proc.returncode == 0
        assert not os.path.lexists(pending)

    else:
        assert "watching decoy:" not in log
        assert "Pending enrollment" in log
        assert proc.returncode == 1

        after = pending.lstat()

        assert after.st_dev == before.st_dev
        assert after.st_ino == before.st_ino
        assert after.st_mode == before.st_mode

    assert state.read_bytes() == original_state
    assert decoy.read_bytes() == original_decoy



def test_pending_completion_fsync_failure(
    fault_core, tmp_path
):
    import stat

    folder = tmp_path / "protected"
    folder.mkdir(mode=0o700)

    trust = tmp_path / "trust"
    trust.mkdir(mode=0o700)

    decoy = folder / "decoy.txt"
    state = trust / "core.state"
    pending = trust / "core.state.pending"
    config = tmp_path / "radar.conf"

    config.write_text(
        f"DECOY_PATH={decoy}\n"
        f"DECOY_TRUST_STATE={state}\n"
    )

    env = os.environ.copy()
    env.pop("RADAR_MONITOR_PATH", None)

    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(
        ROOT / "rules.txt"
    )

    env["RADAR_TEST_FAULT"] = (
        "startup_pending_fsync_error"
    )

    env["RADAR_TEST_TRUST_STATE"] = str(state)

    result = subprocess.run(
        [str(fault_core), "--enroll-decoy"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=10
    )

    assert "[TEST] Completion fsync failed" in (
        result.stderr
    )

    assert "Enrollment durability uncertain" in (
        result.stderr
    )

    assert result.returncode == 1
    assert "enrollment completed" not in result.stderr

    assert decoy.is_file()
    assert state.is_file()
    assert pending.is_file()

    assert stat.S_IMODE(
        pending.stat().st_mode
    ) == 0o600

    assert pending.read_text() == (
        "zero-day-radar-enrollment-pending-v1\n"
    )

    original = {
        path: path.read_bytes()
        for path in (decoy, state, pending)
    }

    env.pop("RADAR_TEST_FAULT", None)

    restarted = subprocess.run(
        [str(fault_core)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=5
    )

    assert restarted.returncode == 1
    assert "Pending enrollment" in restarted.stderr
    assert "watching decoy:" not in restarted.stderr

    for path, content in original.items():
        assert path.read_bytes() == content


@pytest.mark.parametrize("scenario", [
    "create",
    "move_into"
])
def test_runtime_pending_enrollment(
    tmp_path, scenario
):
    import json
    import time

    subprocess.run(
        ["make", "core"], cwd=ROOT, check=True
    )

    folder = tmp_path / "protected"
    folder.mkdir(mode=0o700)

    trust = tmp_path / "trust"
    trust.mkdir(mode=0o700)

    decoy = folder / "decoy.txt"
    state = trust / "core.state"
    pending = trust / "core.state.pending"

    config = tmp_path / "radar.conf"
    diagnostic = tmp_path / "diagnostic.log"
    events = tmp_path / "events.jsonl"

    binary = ROOT / "build/radar_core"

    config.write_text(
        f"DECOY_PATH={decoy}\n"
        f"DECOY_TRUST_STATE={state}\n"
    )

    env = os.environ.copy()
    env.pop("RADAR_MONITOR_PATH", None)

    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(
        ROOT / "rules.txt"
    )

    enrolled = subprocess.run(
        [str(binary), "--enroll-decoy"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=10
    )

    assert enrolled.returncode == 0, enrolled.stderr
    assert not os.path.lexists(pending)

    original_state = state.read_bytes()
    original_decoy = decoy.read_bytes()

    marker = "SYNTHETIC_RUNTIME_PENDING\n"

    with diagnostic.open("w") as err, \
            events.open("w") as out:

        proc = subprocess.Popen(
            [str(binary)],
            cwd=tmp_path,
            env=env,
            stdout=out,
            stderr=err
        )

        try:
            deadline = time.monotonic() + 5

            while "watching decoy:" not in (
                diagnostic.read_text()
            ):
                assert proc.poll() is None
                assert time.monotonic() < deadline
                time.sleep(0.05)

            assert proc.poll() is None

            if scenario == "create":
                pending.write_text(marker)
            else:
                staged = tmp_path / "staged.pending"
                staged.write_text(marker)
                staged.rename(pending)

            deadline = time.monotonic() + 5

            while proc.poll() is None:
                assert time.monotonic() < deadline, (
                    "Engine continued monitoring "
                    "despite pending enrollment"
                )
                time.sleep(0.05)

            assert proc.returncode == 1

        finally:
            if proc.poll() is None:
                proc.terminate()

                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    records = [
        json.loads(line)
        for line in events.read_text().splitlines()
    ]

    assert any(
        e["source"] == "decoy"
        and e["event"] == "trust_invalid"
        and e["level"] == "HIGH"
        for e in records
    ), records

    assert pending.read_text() == marker
    assert state.read_bytes() == original_state
    assert decoy.read_bytes() == original_decoy



def test_startup_wrong_trust_watch(
    fault_core, tmp_path
):
    import json
    import time

    folder = tmp_path / "protected"
    folder.mkdir(mode=0o700)

    trust = tmp_path / "trust"
    trust.mkdir(mode=0o700)

    alternate = tmp_path / "alternate"
    alternate.mkdir(mode=0o700)

    decoy = folder / "decoy.txt"
    state = trust / "core.state"
    config = tmp_path / "radar.conf"
    diagnostic = tmp_path / "diagnostic.log"
    events = tmp_path / "events.jsonl"

    config.write_text(
        f"DECOY_PATH={decoy}\n"
        f"DECOY_TRUST_STATE={state}\n"
    )

    env = os.environ.copy()
    env.pop("RADAR_MONITOR_PATH", None)
    env.pop("RADAR_TEST_FAULT", None)

    env["RADAR_CONF_PATH"] = str(config)
    env["RADAR_RULES_PATH"] = str(
        ROOT / "rules.txt"
    )

    result = subprocess.run(
        [str(fault_core), "--enroll-decoy"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=10
    )

    assert result.returncode == 0, result.stderr

    original_state = state.read_bytes()
    original_decoy = decoy.read_bytes()

    env["RADAR_TEST_FAULT"] = (
        "startup_wrong_trust_watch"
    )

    env["RADAR_TEST_TRUST_PARENT"] = str(trust)
    env["RADAR_TEST_ALT_PARENT"] = str(alternate)

    with diagnostic.open("w") as err, \
            events.open("w") as out:

        proc = subprocess.Popen(
            [str(fault_core)],
            cwd=tmp_path,
            env=env,
            stdout=out,
            stderr=err
        )

        try:
            deadline = time.monotonic() + 5

            while proc.poll() is None:
                if "watching decoy:" in (
                    diagnostic.read_text()
                ):
                    break

                assert time.monotonic() < deadline
                time.sleep(0.05)

        finally:
            if proc.poll() is None:
                proc.terminate()

                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    log = diagnostic.read_text()

    assert "[TEST] Wrong trust watch injected" in log
    assert "watching decoy:" not in log
    assert proc.returncode == 1

    records = [
        json.loads(line)
        for line in events.read_text().splitlines()
    ]

    assert any(
        e["source"] == "decoy"
        and e["event"] == "trust_invalid"
        and e["level"] == "HIGH"
        for e in records
    ), records

    assert state.read_bytes() == original_state
    assert decoy.read_bytes() == original_decoy
