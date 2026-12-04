import stat
import hashlib
import os
import socket
import datetime

class ZeroDaySOCModules:
    _initialized_canaries = set()
    # 1. نظام ملفات الطعم (Honeypot / Canary File)
    @staticmethod
    def setup_honeypot(filename="secret_keys.env"):
        path_key = os.path.abspath(filename)
        expected = b"# CONFIG_PASSWORD=Admin123!_DO_NOT_TOUCH\n"
        expected_hash = hashlib.sha256(expected).digest()

        try:
            try:
                fd = os.open(
                    filename,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                )
            except FileNotFoundError:
                if path_key in ZeroDaySOCModules._initialized_canaries:
                    return "[ALERT] Honeypot file deleted."
                fd = os.open(
                    filename,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600
                )
                with os.fdopen(fd, "wb") as f:
                    f.write(expected)
                ZeroDaySOCModules._initialized_canaries.add(path_key)
                return "[OK] Honeypot initialized."

            with os.fdopen(fd, "rb") as f:
                info = os.fstat(f.fileno())

                if not stat.S_ISREG(info.st_mode):
                    return "[ALERT] Invalid honeypot file type."

                if stat.S_IMODE(info.st_mode) != 0o600:
                    return "[ALERT] Honeypot permissions changed."

                actual_hash = hashlib.sha256(
                    f.read(len(expected) + 1)
                ).digest()

            if actual_hash != expected_hash:
                return "[ALERT] Honeypot integrity violation."
            ZeroDaySOCModules._initialized_canaries.add(path_key)
            return "[OK] Honeypot integrity verified."

        except OSError:
            return "[ALERT] Honeypot file access error."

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
