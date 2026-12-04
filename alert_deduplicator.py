class AlertDeduplicator:

    def __init__(self):
        self.active_alerts = set()

    def update(self, alerts):
        current = set(alerts)
        new_alerts = current - self.active_alerts
        self.active_alerts = current
        return new_alerts
