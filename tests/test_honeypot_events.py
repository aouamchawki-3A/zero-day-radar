from honeypot_events import HoneypotEventAdapter


def test_event_conversion():
    a = HoneypotEventAdapter("/tmp/test_canary.env")
    e = a.update("[ALERT] Honeypot file deleted.")
    assert e["source"] == "python_honeypot"
    assert e["event"] == "delete"
    assert e["level"] == "HIGH"


def test_event_deduplication():
    a = HoneypotEventAdapter("/tmp/test_canary.env")
    s = "[ALERT] Honeypot integrity violation."
    assert a.update(s) is not None
    assert a.update(s) is None
    a.update("[OK] Honeypot integrity verified.")
    assert a.update(s) is not None


def test_monitor_error():
    a = HoneypotEventAdapter("/tmp/test_canary.env")
    e = a.update("[ALERT] Honeypot file access error.")
    assert e["event"] == "monitor_error"
    assert e["level"] == "MEDIUM"


def test_normalized_honeypot_event():
    from python.event_normalizer import normalize_event

    a = HoneypotEventAdapter("/tmp/test_canary.env")
    event = a.update("[ALERT] Honeypot file deleted.")
    result = normalize_event(event)

    assert result is not None
    assert result["severity_score"] == 50.0
    assert result["entity_id"] == "file:/tmp/test_canary.env"


def test_invalid_honeypot_event():
    from python.event_normalizer import normalize_event

    event = {
        "source": "python_honeypot",
        "event": "unknown",
        "level": "HIGH",
        "detail": "/tmp/test_canary.env"
    }

    assert normalize_event(event) is None
