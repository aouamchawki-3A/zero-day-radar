import os
from alert_deduplicator import AlertDeduplicator


class HoneypotEventAdapter:

    RULES = {
        "[ALERT] Honeypot file deleted.": ("delete", "HIGH"),
        "[ALERT] Honeypot state invalid.": ("state_invalid", "HIGH"),
        "[ALERT] Honeypot integrity violation.": ("modify", "HIGH"),
        "[ALERT] Honeypot permissions changed.": ("attrib", "HIGH"),
        "[ALERT] Invalid honeypot file type.": ("invalid_type", "HIGH"),
    }

    def __init__(self, filename):
        self.path = os.path.abspath(filename)
        self.dedup = AlertDeduplicator()

    def update(self, status):
        if status.startswith("[OK]"):
            self.dedup.update([])
            return None

        event, level = self.RULES.get(
            status, ("monitor_error", "MEDIUM")
        )

        if not self.dedup.update([event]):
            return None

        return {
            "source": "python_honeypot",
            "event": event,
            "level": level,
            "detail": self.path,
            "rule": "honeypot_integrity"
        }
