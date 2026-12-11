import stat
import errno
import hashlib
import re
import os
import socket
import datetime

def honeypot_state_path(filename):
    return os.fsdecode(filename) + ".radar-state"


class ZeroDaySOCModules:
    _initialized_canaries = set()
    # 1. نظام ملفات الطعم (Honeypot / Canary File)
    @staticmethod
    def setup_honeypot(filename="secret_keys.env"):
        filename = os.path.abspath(os.fsdecode(filename))
        path_key = filename
        parent = os.path.dirname(filename)
        parent_fd = None
        expected = b"# CONFIG_PASSWORD=Admin123!_DO_NOT_TOUCH\n"
        expected_hash = hashlib.sha256(expected).digest()

        state_path = honeypot_state_path(filename)
        state_data = b"zero-day-radar-honeypot-v2\n"

        def open_parent_chain():
            flags = (
                os.O_RDONLY | os.O_DIRECTORY |
                os.O_NOFOLLOW | os.O_CLOEXEC
            )

            fd = os.open("/", flags)
            snapshots = []

            def validate_directory(info, final=False):
                uid = os.geteuid()

                if not stat.S_ISDIR(info.st_mode):
                    raise OSError(errno.ESTALE, "Invalid directory")

                if final:
                    allowed = (
                        info.st_uid == uid
                        and (info.st_mode & 0o022) == 0
                    )
                else:
                    allowed = (
                        info.st_uid in (0, uid)
                        and (
                            (info.st_mode & 0o022) == 0
                            or (
                                info.st_uid == 0
                                and bool(
                                    info.st_mode & stat.S_ISVTX
                                )
                            )
                        )
                    )

                if not allowed:
                    raise OSError(errno.ESTALE, "Unsafe directory")

                snapshots.append((
                    info.st_dev,
                    info.st_ino,
                    info.st_uid,
                    info.st_mode
                ))

            try:
                components = [
                    part for part in parent.split(os.sep)
                    if part
                ]

                validate_directory(
                    os.fstat(fd),
                    final=not components
                )

                for index, part in enumerate(components):
                    child = os.open(
                        part, flags, dir_fd=fd
                    )

                    os.close(fd)
                    fd = child

                    validate_directory(
                        os.fstat(fd),
                        final=index == len(components) - 1
                    )

                return fd, tuple(snapshots)

            except BaseException:
                os.close(fd)
                raise

        def parent_matches():
            try:
                current_fd, current_chain = open_parent_chain()
            except OSError:
                return False

            try:
                current = os.fstat(current_fd)

                return (
                    current_chain == parent_chain
                    and current.st_dev == parent_info.st_dev
                    and current.st_ino == parent_info.st_ino
                    and current.st_mode == parent_info.st_mode
                    and current.st_uid == parent_info.st_uid
                )
            finally:
                os.close(current_fd)

        def open_child(path, flags, mode=0o777):
            if not parent_matches():
                raise OSError(errno.ESTALE, "Parent directory changed")

            return os.open(
                os.path.basename(path),
                flags,
                mode,
                dir_fd=parent_fd
            )

        def same_snapshot(path, previous):
            if not parent_matches():
                return False
            try:
                current = os.stat(
                    os.path.basename(path),
                    dir_fd=parent_fd,
                    follow_symlinks=False
                )
            except FileNotFoundError:
                return False

            fields = (
                "st_dev", "st_ino", "st_mode",
                "st_uid", "st_gid", "st_nlink",
                "st_size", "st_mtime_ns", "st_ctime_ns"
            )

            return parent_matches() and all(
                getattr(previous, field) ==
                getattr(current, field)
                for field in fields
            )

        def decoy_change_alert():
            if not parent_matches():
                return "[ALERT] Honeypot integrity violation."

            try:
                os.stat(
                    os.path.basename(filename),
                    dir_fd=parent_fd,
                    follow_symlinks=False
                )
            except FileNotFoundError:
                return "[ALERT] Honeypot file deleted."
            except OSError:
                pass

            return "[ALERT] Honeypot integrity violation."

        def state_record(info):
            fields = (
                parent_info.st_dev,
                parent_info.st_ino,
                info.st_dev,
                info.st_ino,
                info.st_uid,
                info.st_mode
            )
            return state_data + (
                ":".join(str(value) for value in fields)
                + "\n"
            ).encode("ascii")

        try:
            parent_fd, parent_chain = open_parent_chain()
            parent_info = os.fstat(parent_fd)

            if not parent_matches():
                return "[ALERT] Honeypot integrity violation."

            state_exists = True
            try:
                state_fd = open_child(
                    state_path,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                )
            except FileNotFoundError:
                state_exists = False
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    return "[ALERT] Honeypot state invalid."
                raise
            else:
                with os.fdopen(state_fd, "rb") as f:
                    info = os.fstat(f.fileno())
                    state_info = info
                    if (
                        not stat.S_ISREG(info.st_mode)
                        or stat.S_IMODE(info.st_mode) != 0o600
                        or info.st_uid != os.geteuid()
                        or info.st_nlink != 1
                        or not 0 < info.st_size <= 512
                        or not same_snapshot(state_path, state_info)
                    ):
                        return "[ALERT] Honeypot state invalid."

                    stored_state = f.read(513)

                    if (
                        info.st_size != len(stored_state)
                        or len(stored_state) > 512
                        or not re.fullmatch(
                            re.escape(state_data)
                            + rb"(?:[0-9]+:){5}[0-9]+\n",
                            stored_state
                        )
                        or not same_snapshot(state_path, state_info)
                    ):
                        return "[ALERT] Honeypot state invalid."

            try:
                fd = open_child(
                    filename,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                )
            except FileNotFoundError:
                if (
                    state_exists
                    or path_key in ZeroDaySOCModules._initialized_canaries
                ):
                    return "[ALERT] Honeypot file deleted."
                state_fd = open_child(
                    state_path,
                    os.O_WRONLY | os.O_CREAT |
                    os.O_EXCL | os.O_NOFOLLOW,
                    0o600
                )

                with os.fdopen(state_fd, "wb") as sf:
                    if not parent_matches():
                        return "[ALERT] Honeypot state invalid."

                    os.fchmod(sf.fileno(), 0o600)
                    sf.write(b"enrollment-pending\n")
                    sf.flush()
                    os.fsync(sf.fileno())
                    state_info = os.fstat(sf.fileno())

                    if (
                        state_info.st_nlink != 1
                        or not same_snapshot(state_path, state_info)
                    ):
                        return "[ALERT] Honeypot state invalid."

                    os.fsync(parent_fd)

                    fd = open_child(
                        filename,
                        os.O_WRONLY | os.O_CREAT |
                        os.O_EXCL | os.O_NOFOLLOW,
                        0o600
                    )

                    with os.fdopen(fd, "wb") as f:
                        if not parent_matches():
                            return "[ALERT] Honeypot integrity violation."

                        os.fchmod(f.fileno(), 0o600)
                        f.write(expected)
                        f.flush()
                        os.fsync(f.fileno())
                        info = os.fstat(f.fileno())

                        if (
                            info.st_nlink != 1
                            or info.st_uid != os.geteuid()
                            or not same_snapshot(filename, info)
                        ):
                            return decoy_change_alert()

                    os.fsync(parent_fd)

                    if not same_snapshot(state_path, state_info):
                        return "[ALERT] Honeypot state invalid."

                    if not same_snapshot(filename, info):
                        return decoy_change_alert()

                    sf.seek(0)
                    sf.write(state_record(info))
                    sf.truncate()
                    sf.flush()
                    os.fsync(sf.fileno())
                    state_info = os.fstat(sf.fileno())

                    os.fsync(parent_fd)

                    if not same_snapshot(state_path, state_info):
                        return "[ALERT] Honeypot state invalid."

                    if not same_snapshot(filename, info):
                        return decoy_change_alert()

                ZeroDaySOCModules._initialized_canaries.add(path_key)
                return "[OK] Honeypot initialized."

            with os.fdopen(fd, "rb") as f:
                info = os.fstat(f.fileno())

                if not stat.S_ISREG(info.st_mode):
                    return "[ALERT] Invalid honeypot file type."

                if stat.S_IMODE(info.st_mode) != 0o600:
                    return "[ALERT] Honeypot permissions changed."

                if (
                    info.st_uid != os.geteuid()
                    or info.st_nlink != 1
                ):
                    return "[ALERT] Honeypot integrity violation."

                actual_hash = hashlib.sha256(
                    f.read(len(expected) + 1)
                ).digest()

                if not same_snapshot(filename, info):
                    return decoy_change_alert()

            if actual_hash != expected_hash:
                return "[ALERT] Honeypot integrity violation."
            if not state_exists:
                return "[ALERT] Honeypot state invalid."

            if stored_state != state_record(info):
                return "[ALERT] Honeypot integrity violation."

            if not same_snapshot(
                state_path, state_info
            ):
                return "[ALERT] Honeypot state invalid."

            if not same_snapshot(filename, info):
                return decoy_change_alert()

            ZeroDaySOCModules._initialized_canaries.add(path_key)
            return "[OK] Honeypot integrity verified."

        except OSError as exc:
            if exc.errno == errno.ESTALE:
                return "[ALERT] Honeypot integrity violation."
            return "[ALERT] Honeypot file access error."
        finally:
            if parent_fd is not None:
                os.close(parent_fd)

    # 2. فحص المنافذ السريع (Port Scanner)
    @staticmethod
    def scan_ports(target="127.0.0.1", ports=[21, 22, 80, 443, 4444, 8080]):
        """فحص المنافذ الحرجة محلياً لمعرفة المفتوح منها"""
        results = []
        for port in ports:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.5)
                result = s.connect_ex((target, port))
                if result == 0:
                    results.append(f"Port {port}: OPEN 🔓")
                s.close()
            except Exception:
                pass
        return results if results else ["No critical ports open."]

    # 3. تحليل سجلات النظام (Log Analyzer - Auth Logs)
    @staticmethod
    def analyze_auth_logs():
        """فحص محاولات تسجيل الدخول الفاشلة في لينكس (إذا كان متاحاً)"""
        log_path = "/var/log/auth.log"
        failed_attempts = 0
       
        if not os.path.exists(log_path):
            return "Auth log not accessible on this environment."
           
        try:
            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
                # نأخذ آخر 100 سطر للتحليل السريع
                for line in lines[-100:]:
                    if "Failed password" in line:
                        failed_attempts += 1
           
            if failed_attempts > 5:
                return f"[WARNING ⚠️] High failed login attempts detected: {failed_attempts} failures!"
            else:
                return f"[OK] Auth logs normal. Failed attempts: {failed_attempts}"
        except PermissionError:
            return "[NOTICE] Root permission required to read auth logs."
        except Exception as e:
            return f"Error reading logs: {e}"
