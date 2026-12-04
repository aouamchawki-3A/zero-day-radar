from alert_deduplicator import AlertDeduplicator


def test_duplicate_alert():
    d = AlertDeduplicator()
    assert d.update(["A"]) == {"A"}
    assert d.update(["A"]) == set()


def test_alert_recovery():
    d = AlertDeduplicator()
    d.update(["A"])
    assert d.update([]) == set()
    assert d.update(["A"]) == {"A"}


def test_new_threat():
    d = AlertDeduplicator()
    d.update(["A"])
    assert d.update(["A", "B"]) == {"B"}
    assert d.active_alerts == {"A", "B"}
